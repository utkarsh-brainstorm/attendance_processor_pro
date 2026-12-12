from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional


def _parse_iso_date(date_str: Optional[str]) -> Optional[str]:
    if not date_str:
        return None
    cleaned = date_str.strip()
    if not cleaned:
        return None
    datetime.strptime(cleaned, "%Y-%m-%d")
    return cleaned


def _emp_sort_key(emp_id: str):
    return (0, int(emp_id)) if emp_id.isdigit() else (1, emp_id)


def build_daily_attendance(
    employees: Dict[str, str],
    punches: List[Dict[str, Any]],
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    search: str = "",
) -> Dict[str, Any]:
    """
    Pair raw device punches into daily attendance rows with Employee ID, Name, Date, In, Out.

    First punch of the day becomes `In`; last punch of the day becomes `Out`
    (left blank if the employee punched only once that day).
    """
    start_bound = _parse_iso_date(start_date)
    end_bound = _parse_iso_date(end_date)
    if start_bound and end_bound and start_bound > end_bound:
        start_bound, end_bound = end_bound, start_bound

    emp_names: Dict[str, str] = {}
    for k, v in (employees or {}).items():
        emp_names[str(k).strip()] = (v or "").strip()

    grouped: Dict[tuple, List[datetime]] = defaultdict(list)
    total_raw_punches = 0

    for punch in punches or []:
        emp_id = str(punch.get("emp_id", "")).strip()
        ts_str = str(punch.get("timestamp", "")).strip()
        if not emp_id or not ts_str:
            continue
        try:
            dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            try:
                dt = datetime.fromisoformat(ts_str)
            except ValueError:
                continue

        total_raw_punches += 1
        date_key = dt.strftime("%Y-%m-%d")
        if start_bound and date_key < start_bound:
            continue
        if end_bound and date_key > end_bound:
            continue

        grouped[(emp_id, date_key)].append(dt)

    query = (search or "").strip().lower()
    rows: List[Dict[str, Any]] = []

    sorted_keys = sorted(grouped.keys(), key=lambda item: (item[1], _emp_sort_key(item[0])))
    for emp_id, date_key in sorted_keys:
        times = sorted(grouped[(emp_id, date_key)])
        name = emp_names.get(emp_id, "") or f"Employee {emp_id}"
        in_time = times[0].strftime("%H:%M:%S")
        out_time = times[-1].strftime("%H:%M:%S") if len(times) > 1 else ""

        if query and query not in emp_id.lower() and query not in name.lower():
            continue

        rows.append(
            {
                "emp_id": emp_id,
                "name": name,
                "date": date_key,
                "in_time": in_time,
                "out_time": out_time,
                "punch_count": len(times),
            }
        )

    return {
        "rows": rows,
        "summary": {
            "employee_count": len(emp_names),
            "raw_punch_count": total_raw_punches,
            "filtered_row_count": len(rows),
            "single_punch_days": sum(1 for r in rows if not r["out_time"]),
        },
    }
