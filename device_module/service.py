"""
device_module/service.py
========================
Service facade integrating the EasyWay device module into AttendanceProcessor Pro V17
as a clean, independent module without altering existing Excel import pipelines.
"""

from __future__ import annotations

import glob
import os
import shutil
from datetime import date, datetime, timedelta
from typing import Any, Dict, List, Optional

import core.db as db
from core.recompute import recompute_for_employee
from . import attendance, fk_client


def _to_hhmm(time_str: Optional[str]) -> Optional[str]:
    """Normalize 'HH:MM:SS' or 'HH:MM' to 5-char 'HH:MM'."""
    if not time_str:
        return None
    cleaned = str(time_str).strip()
    if not cleaned:
        return None
    parts = cleaned.split(":")
    if len(parts) >= 2:
        try:
            hh = int(parts[0])
            mm = int(parts[1])
            if 0 <= hh < 24 and 0 <= mm < 60:
                return f"{hh:02d}:{mm:02d}"
        except ValueError:
            return None
    return None


def _time_to_mins(hhmm: str) -> int:
    hh, mm = map(int, hhmm.split(":"))
    return hh * 60 + mm


def _compute_work_mins(pin: Optional[str], pout: Optional[str]) -> Optional[int]:
    if not pin or not pout:
        return None
    diff = _time_to_mins(pout) - _time_to_mins(pin)
    if diff < 0:
        diff += 24 * 60
    return max(0, diff)


class DeviceService:
    """Stateful helper managing device connection, punch caching, and DB import."""

    def __init__(self) -> None:
        self._last_employees: Dict[str, str] = {}
        self._last_punches: List[Dict[str, Any]] = []
        self._last_host: str = ""
        self._last_resolved_ip: str = ""

    def get_initial_state(self) -> Dict[str, Any]:
        cfg = fk_client.load_config()
        today = date.today()
        first_of_month = today.replace(day=1)
        return {
            "config": cfg,
            "network": fk_client.get_network_summary(),
            "today": today.isoformat(),
            "default_start_date": first_of_month.isoformat(),
            "default_end_date": today.isoformat(),
            "cached_punches": len(self._last_punches),
            "cached_employees": len(self._last_employees),
        }

    def scan_wifi(self, port: int = 5005) -> Dict[str, Any]:
        return fk_client.scan_network(port=int(port))

    def test_connection(
        self,
        host: str,
        port: int = 5005,
        machine_no: int = 1,
        password: int = 0,
    ) -> Dict[str, Any]:
        res = fk_client.test_connection(
            host=host,
            port=int(port),
            machine_no=int(machine_no),
            password=int(password),
            probe_siblings=True,
        )
        if res.get("ok"):
            live_ip = res.get("resolved_ip") or host
            self._last_resolved_ip = live_ip
            fk_client.save_config(
                {
                    "host": live_ip,
                    "port": int(port),
                    "machine_no": int(machine_no),
                    "password": int(password),
                }
            )
        else:
            fk_client.save_config(
                {
                    "host": host,
                    "port": int(port),
                    "machine_no": int(machine_no),
                    "password": int(password),
                }
            )
        return res

    def fetch_punches(
        self,
        host: str,
        port: int = 5005,
        machine_no: int = 1,
        password: int = 0,
        start_date: str = "",
        end_date: str = "",
        search: str = "",
    ) -> Dict[str, Any]:
        raw = fk_client.fetch_raw(
            host=host,
            port=int(port),
            machine_no=int(machine_no),
            password=int(password),
            new_only=False,
            probe_siblings=True,
        )
        if not raw.get("ok"):
            return raw

        live_ip = raw.get("resolved_ip") or host
        fk_client.save_config(
            {
                "host": live_ip,
                "port": int(port),
                "machine_no": int(machine_no),
                "password": int(password),
            }
        )

        self._last_employees = raw.get("employees") or {}
        self._last_punches = raw.get("punches") or []
        self._last_host = host
        self._last_resolved_ip = live_ip

        parsed = attendance.build_daily_attendance(
            employees=self._last_employees,
            punches=self._last_punches,
            start_date=start_date,
            end_date=end_date,
            search=search,
        )
        return {
            "ok": True,
            "host": live_ip,
            "resolved_ip": live_ip,
            "transport": raw.get("transport", "native-tcp"),
            "network": raw.get("network"),
            "probed_ips": raw.get("probed_ips") or [],
            "warnings": raw.get("warnings") or [],
            "rows": parsed["rows"],
            "summary": parsed["summary"],
        }

    def filter_cached(
        self,
        start_date: str = "",
        end_date: str = "",
        search: str = "",
    ) -> Dict[str, Any]:
        parsed = attendance.build_daily_attendance(
            employees=self._last_employees,
            punches=self._last_punches,
            start_date=start_date,
            end_date=end_date,
            search=search,
        )
        return {
            "ok": True,
            "rows": parsed["rows"],
            "summary": parsed["summary"],
        }

    def import_punches_to_db(
        self,
        start_date: str,
        end_date: str,
        mark_absent: bool = False,
        overwrite_manual: bool = False,
    ) -> Dict[str, Any]:
        """
        Import cached device punches strictly matching [start_date, end_date] into
        AttendanceProcessor Pro's `attendance_raw` table.
        """
        start_s = (start_date or "").strip()
        end_s = (end_date or "").strip()
        if not start_s or not end_s:
            return {"ok": False, "error": "Please select both From Date and To Date before importing."}
        if start_s > end_s:
            start_s, end_s = end_s, start_s

        if not self._last_punches and not mark_absent:
            return {
                "ok": False,
                "error": "No fetched device records in memory. Click 'Fetch Attendance' first.",
            }

        parsed = attendance.build_daily_attendance(
            employees=self._last_employees,
            punches=self._last_punches,
            start_date=start_s,
            end_date=end_s,
            search="",
        )
        rows = parsed["rows"]

        if not rows and not mark_absent:
            return {
                "ok": False,
                "error": f"No punches found on device between {start_s} and {end_s}.",
            }

        # Safe DB backup before mutation
        db_path = db.get_db_path()
        if os.path.exists(db_path):
            backup_dir = os.path.join(os.path.dirname(db_path), "backups")
            os.makedirs(backup_dir, exist_ok=True)
            backup_name = f"attendance_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
            try:
                shutil.copy2(db_path, os.path.join(backup_dir, backup_name))
                backups = sorted(glob.glob(os.path.join(backup_dir, "attendance_backup_*.db")))
                while len(backups) > 12:
                    os.remove(backups.pop(0))
            except Exception:
                pass

        known_before = db.get_known_emp_codes()
        late_thresh = db.get_setting("late_threshold", "09:15")
        early_thresh = db.get_setting("early_leave_threshold", "15:30")
        org_name = db.get_setting("org_name", "") or "Device"
        source_ip = self._last_resolved_ip or "Device"
        report_label = f"Device ({source_ip})"

        inserted = 0
        updated = 0
        skipped_manual = 0
        affected_codes = set()
        punched_pairs = set()

        conn = db._connect()
        try:
            for r in rows:
                emp_code = str(r["emp_id"]).strip()
                emp_name = str(r["name"] or f"Emp-{emp_code}").strip()
                work_date = str(r["date"]).strip()
                in_hhmm = _to_hhmm(r.get("in_time"))
                out_hhmm = _to_hhmm(r.get("out_time"))
                punch_count = int(r.get("punch_count") or 0)

                # Single punch placement heuristic matching core/parser.py
                if punch_count == 1 or (in_hhmm and not out_hhmm):
                    single_t = in_hhmm or out_hhmm
                    if single_t:
                        if _time_to_mins(single_t) < 12 * 60:
                            in_hhmm, out_hhmm = single_t, None
                        else:
                            in_hhmm, out_hhmm = None, single_t

                work_mins = _compute_work_mins(in_hhmm, out_hhmm)
                work_hrs = round(work_mins / 60.0, 2) if work_mins is not None else None
                status = "PRESENT" if (in_hhmm or out_hhmm) else "ABSENT"

                is_late = 1 if (in_hhmm and _time_to_mins(in_hhmm) > _time_to_mins(late_thresh)) else 0
                left_early = 1 if (out_hhmm and _time_to_mins(out_hhmm) < _time_to_mins(early_thresh)) else 0

                punched_pairs.add((emp_code, work_date))
                affected_codes.add(emp_code)

                existing = conn.execute(
                    "SELECT id, source, punch_in, punch_out FROM attendance_raw WHERE emp_code=? AND work_date=?",
                    (emp_code, work_date),
                ).fetchone()

                if existing:
                    if existing["source"] == "manual" and not overwrite_manual:
                        skipped_manual += 1
                        continue
                    conn.execute(
                        """
                        UPDATE attendance_raw
                        SET punch_in=?, punch_out=?, work_hours=?, work_minutes=?,
                            status=?, is_late=?, left_early=?, source='device',
                            report_file=?, company_name=?
                        WHERE id=?
                        """,
                        (
                            in_hhmm,
                            out_hhmm,
                            work_hrs,
                            work_mins,
                            status,
                            is_late,
                            left_early,
                            report_label,
                            org_name,
                            existing["id"],
                        ),
                    )
                    updated += 1
                else:
                    conn.execute(
                        """
                        INSERT INTO attendance_raw
                        (report_file, report_period_start, report_period_end, company_name,
                         emp_code, emp_name, work_date, status, punch_in, punch_out,
                         work_hours, work_minutes, is_late, left_early, source)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'device')
                        """,
                        (
                            report_label,
                            start_s,
                            end_s,
                            org_name,
                            emp_code,
                            emp_name,
                            work_date,
                            status,
                            in_hhmm,
                            out_hhmm,
                            work_hrs,
                            work_mins,
                            is_late,
                            left_early,
                        ),
                    )
                    inserted += 1

            # Optional: mark active employees with no punch in [start_s, end_s] as ABSENT
            if mark_absent:
                d_cur = date.fromisoformat(start_s)
                d_end = date.fromisoformat(end_s)
                # Build employee pool from active DB employees + device directory
                active_rows = conn.execute(
                    "SELECT emp_code, COALESCE(emp_name_override, emp_name) AS name FROM employee_salary WHERE COALESCE(is_disabled,0)=0"
                ).fetchall()
                pool_emps: Dict[str, str] = {str(r["emp_code"]): str(r["name"] or r["emp_code"]) for r in active_rows}
                for eid, ename in (self._last_employees or {}).items():
                    eid_s = str(eid).strip()
                    if eid_s not in pool_emps:
                        # Check disabled
                        dis = conn.execute("SELECT is_disabled FROM employee_salary WHERE emp_code=?", (eid_s,)).fetchone()
                        if dis and dis["is_disabled"]:
                            continue
                        pool_emps[eid_s] = str(ename or f"Emp-{eid_s}").strip()

                while d_cur <= d_end:
                    ds = d_cur.isoformat()
                    for eid_s, ename in pool_emps.items():
                        if (eid_s, ds) in punched_pairs:
                            continue
                        existing = conn.execute(
                            "SELECT id FROM attendance_raw WHERE emp_code=? AND work_date=?",
                            (eid_s, ds),
                        ).fetchone()
                        if not existing:
                            conn.execute(
                                """
                                INSERT INTO attendance_raw
                                (report_file, report_period_start, report_period_end, company_name,
                                 emp_code, emp_name, work_date, status, punch_in, punch_out,
                                 work_hours, work_minutes, is_late, left_early, source)
                                VALUES (?, ?, ?, ?, ?, ?, ?, 'ABSENT', NULL, NULL, NULL, NULL, 0, 0, 'device')
                                """,
                                (report_label, start_s, end_s, org_name, eid_s, ename, ds),
                            )
                            inserted += 1
                            affected_codes.add(eid_s)
                    d_cur += timedelta(days=1)

            conn.execute(
                """
                INSERT INTO import_log (filename, imported_at, rows_imported, period_start, period_end, company_name)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    f"Device Sync ({start_s} to {end_s})",
                    datetime.now().isoformat(),
                    inserted + updated,
                    start_s,
                    end_s,
                    org_name,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        # Recompute 4-tier shift flags & calendar statuses for all affected employees
        for ec in affected_codes:
            try:
                recompute_for_employee(ec)
            except Exception:
                pass

        known_after = db.get_known_emp_codes()
        added_codes = set(affected_codes) - set(known_before.keys())

        return {
            "ok": True,
            "start_date": start_s,
            "end_date": end_s,
            "inserted": inserted,
            "updated": updated,
            "skipped_manual": skipped_manual,
            "employees": len(affected_codes),
            "added_employees": [f"{c}: {known_after.get(c, c)}" for c in sorted(added_codes)],
        }

    def import_today(
        self,
        host: str,
        port: int = 5005,
        machine_no: int = 1,
        password: int = 0,
        mark_absent: bool = False,
    ) -> Dict[str, Any]:
        """One-click: fetch from biometric device and import strictly today's punches."""
        today_str = date.today().isoformat()
        fetched = self.fetch_punches(
            host=host,
            port=port,
            machine_no=machine_no,
            password=password,
            start_date=today_str,
            end_date=today_str,
            search="",
        )
        if not fetched.get("ok"):
            return fetched

        imp = self.import_punches_to_db(
            start_date=today_str,
            end_date=today_str,
            mark_absent=mark_absent,
        )
        if not imp.get("ok"):
            return imp

        imp["fetch"] = fetched
        imp["rows"] = fetched.get("rows", [])
        imp["summary"] = fetched.get("summary", {})
        imp["resolved_ip"] = fetched.get("resolved_ip", host)
        return imp
