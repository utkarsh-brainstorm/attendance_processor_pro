"""
EasyWay Pure-Python FKAttend / WitEasy TCP Protocol Client.

Because buying your own biometric attendance clock shouldn't force you to run
a 32-bit Windows-only, license-key-gated legacy GUI as Administrator just to
read your own punch timestamps.
"""

from __future__ import annotations

import json
import re
import socket
import struct
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


# Reversed from FKAttend.dll + FKViaDev.dll (used by ONtime for Secureye S-B8CB).
REQ_MAGIC = 0xAA55  # 55 AA on wire (little-endian uint16)
RESP_MAGIC = b"\xAA\x55"
DATA_MAGIC = b"\x55\xAA"

CMD_GET_INFO = 0x13
CMD_AUTH = 0x80
CMD_ENABLE_DEVICE = 0x81
CMD_READ_USER_IDS = 0x97
CMD_LOAD_NEW_LOGS = 0xA1
CMD_MARK_LOGS_READ = 0xA2
CMD_LOAD_ALL_LOGS = 0xA4
CMD_GET_STATUS = 0xB4
CMD_GET_PRODUCT_DATA = 0xC3
CMD_GET_USER_NAME_SHORT = 0xC7
CMD_GET_USER_INFO = 0xE8

STATUS_SUCCESS = 1
STATUS_FAIL = 0xFD

STATUS_IDX_NEW_LOG = 6
STATUS_IDX_ALL_LOG = 8


class FkProtocolError(RuntimeError):
    def __init__(self, message: str, code: int = -1) -> None:
        super().__init__(message)
        self.code = code


def _decode_utf16le_name(raw: bytes) -> str:
    if not raw:
        return ""
    if len(raw) % 2 == 1:
        raw = raw[:-1]
    try:
        text = raw.decode("utf-16le", errors="ignore")
    except Exception:
        text = raw.decode("utf-8", errors="ignore")
    text = text.split("\x00", 1)[0]
    cleaned = "".join(ch for ch in text if ch.isprintable()).strip()
    if cleaned:
        return cleaned
    # Some firmware models store single-byte ASCII/UTF-8 names instead of UTF-16LE.
    try:
        alt = raw.decode("utf-8", errors="ignore").split("\x00", 1)[0]
        return "".join(ch for ch in alt if ch.isprintable()).strip()
    except Exception:
        return ""


def _parse_comm_interface_id(raw_cfg: bytes) -> str:
    text = raw_cfg.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
    if not text:
        return "11"
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and parsed.get("CommunicationInterfaceId"):
            return str(parsed["CommunicationInterfaceId"]).strip()
    except Exception:
        pass
    m = re.search(r'"?CommunicationInterfaceId"?\s*:\s*"?([0-9_]+)"?', text)
    return m.group(1) if m else "11"


def _decode_log_record_cif11(rec: bytes) -> Optional[Tuple[str, int, int, str]]:
    """Decode 12-byte (CIF11/12/14) or 20-byte (CIF11_2/12_1/14_1/15) punch record."""
    if len(rec) < 12:
        return None
    enroll_no = struct.unpack_from("<I", rec, 0)[0]
    verify_mode = rec[5]
    in_out_mode = rec[6]
    second = rec[7]
    ts = struct.unpack_from("<I", rec, 8)[0]

    year = ((ts >> 2) & 0x3FF) + 1900
    month = (ts >> 12) & 0x0F
    day = (ts >> 16) & 0x1F
    hour = (ts >> 21) & 0x1F
    minute = (ts >> 26) & 0x3F
    if enroll_no == 0:
        return None
    try:
        dt = datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None
    return str(enroll_no), verify_mode, in_out_mode, dt.strftime("%Y-%m-%d %H:%M:%S")


def _decode_log_record_cif10(rec: bytes) -> Optional[Tuple[str, int, int, str]]:
    """Decode legacy 12-byte (CIF10 / Gen) punch record."""
    if len(rec) < 12:
        return None
    mode_byte = rec[1]
    verify_mode = mode_byte & 0x3F
    in_out_mode = mode_byte >> 6
    second = rec[3]
    enroll_no = struct.unpack_from("<I", rec, 4)[0]
    d_word, t_word = struct.unpack_from("<HH", rec, 8)
    year = d_word & 0x0FFF
    month = (d_word >> 12) & 0x0F
    day = t_word & 0x1F
    hour = (t_word >> 5) & 0x1F
    minute = (t_word >> 10) & 0x3F
    if enroll_no == 0:
        return None
    try:
        dt = datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None
    return str(enroll_no), verify_mode, in_out_mode, dt.strftime("%Y-%m-%d %H:%M:%S")


class FkTcpClient:
    """Cross-platform raw TCP client for Secureye S-B8CB / WitEasy FKAttend devices."""

    def __init__(
        self,
        host: str,
        port: int = 5005,
        machine_no: int = 1,
        password: int = 0,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.machine_no = int(machine_no) & 0xFF
        self.password = int(password)
        self.timeout = float(timeout)
        self.sock: Optional[socket.socket] = None
        self.seq = 0
        self.block_size = 0x400
        self.fw_version = 0
        self.comm_id = "11"
        self._rx_buf = bytearray()

    def __enter__(self) -> "FkTcpClient":
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _next_seq(self) -> int:
        self.seq = (self.seq + 1) & 0xFFFF
        if self.seq == 0:
            self.seq = 1
        return self.seq

    def _send_packet(
        self,
        cmd: int,
        arg1: int = 0,
        arg2: int = 0,
        block_no: int = 0,
        data: Optional[bytes] = None,
        data_len_override: Optional[int] = None,
    ) -> int:
        if self.sock is None:
            raise FkProtocolError("Socket is not connected.", code=-2)

        seq = self._next_seq()
        w_data_len = data_len_override if data_len_override is not None else (len(data) if data else 0)
        hdr = struct.pack(
            "<HBB I HHH H",
            REQ_MAGIC,
            self.machine_no,
            cmd & 0xFF,
            arg1 & 0xFFFFFFFF,
            arg2 & 0xFFFF,
            block_no & 0xFFFF,
            w_data_len & 0xFFFF,
            seq,
        )
        if data:
            pkt = hdr + DATA_MAGIC + data + b"\x00\x00"
        else:
            pkt = hdr
        try:
            self.sock.sendall(pkt)
        except OSError as exc:
            raise FkProtocolError(f"Failed to send command to device: {exc}", code=-3) from exc
        return seq

    def _recv_packet(self, expected_seq: int, expect_data_len: int = 0) -> Tuple[int, int, bytes]:
        if self.sock is None:
            raise FkProtocolError("Socket is not connected.", code=-2)

        while True:
            idx = self._find_header(expected_seq)
            if idx != -1 and len(self._rx_buf) >= idx + 10:
                status = self._rx_buf[idx + 3]
                reply_arg = struct.unpack_from("<I", self._rx_buf, idx + 4)[0]

                if status == STATUS_FAIL:
                    del self._rx_buf[: idx + 10]
                    return status, reply_arg, b""

                if status == STATUS_SUCCESS and expect_data_len > 0:
                    needed = idx + 12 + expect_data_len
                    # Some firmwares append a 2-byte trailer; only block on the actual payload length.
                    if len(self._rx_buf) >= needed:
                        if bytes(self._rx_buf[idx + 10 : idx + 12]) != DATA_MAGIC:
                            del self._rx_buf[: idx + 2]
                            continue
                        payload = bytes(self._rx_buf[idx + 12 : idx + 12 + expect_data_len])
                        consume = needed + 2 if len(self._rx_buf) >= needed + 2 else needed
                        del self._rx_buf[:consume]
                        return status, reply_arg, payload
                else:
                    del self._rx_buf[: idx + 10]
                    return status, reply_arg, b""

            try:
                chunk = self.sock.recv(65536)
            except socket.timeout as exc:
                raise FkProtocolError("Timed out waiting for response from device.", code=-4) from exc
            except OSError as exc:
                raise FkProtocolError(f"Socket read error: {exc}", code=-4) from exc

            if not chunk:
                raise FkProtocolError("Device closed the TCP connection unexpectedly.", code=-4)
            self._rx_buf.extend(chunk)

    def _find_header(self, expected_seq: int) -> int:
        start = 0
        while True:
            idx = self._rx_buf.find(RESP_MAGIC, start)
            if idx == -1 or idx + 10 > len(self._rx_buf):
                return -1
            seq = struct.unpack_from("<H", self._rx_buf, idx + 8)[0]
            if seq == 0 or seq == expected_seq:
                return idx
            start = idx + 1

    def send_command(self, cmd: int, arg1: int = 0) -> Tuple[int, int]:
        seq = self._send_packet(cmd=cmd, arg1=arg1, arg2=0, block_no=0, data=None, data_len_override=0)
        status, reply_arg, _ = self._recv_packet(seq, expect_data_len=0)
        return status, reply_arg

    def read_data(self, cmd: int, total_len: int, arg1: int = 0) -> Tuple[int, bytes]:
        if total_len <= 0:
            return STATUS_SUCCESS, b""
        out = bytearray()
        block_no = 0
        reply_flag = 0
        remaining = total_len
        while remaining > 0:
            chunk_len = min(remaining, self.block_size)
            seq = self._send_packet(
                cmd=cmd,
                arg1=arg1,
                arg2=reply_flag,
                block_no=block_no,
                data=None,
                data_len_override=chunk_len,
            )
            status, _reply_arg, payload = self._recv_packet(seq, expect_data_len=chunk_len)
            if status != STATUS_SUCCESS:
                return status, bytes(out)
            out.extend(payload)
            remaining -= chunk_len
            block_no += 1
            reply_flag = 1
        return STATUS_SUCCESS, bytes(out)

    def write_read_data(self, cmd: int, write_data: bytes, read_len: int, arg1: int = 0) -> Tuple[int, bytes]:
        # Step 1: upload request block (cmd write phase via block_no=0).
        seq = self._send_packet(
            cmd=cmd,
            arg1=arg1,
            arg2=len(write_data),
            block_no=0,
            data=write_data,
        )
        status, _reply_arg, _ = self._recv_packet(seq, expect_data_len=0)
        if status != STATUS_SUCCESS:
            return status, b""
        # Step 2: read response payload from device.
        return self.read_data(cmd=cmd, total_len=read_len, arg1=arg1)

    def connect(self) -> None:
        self.close()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.host, self.port))
        except OSError as exc:
            sock.close()
            raise FkProtocolError(
                f"Could not connect to {self.host}:{self.port} ({exc}). Check IP, port, and Wi-Fi/LAN reachability.",
                code=-2,
            ) from exc

        self.sock = sock
        self._rx_buf.clear()

        status, _ = self.send_command(CMD_AUTH, arg1=self.password)
        if status != STATUS_SUCCESS:
            self.close()
            raise FkProtocolError("Device rejected the communication password.", code=-3)

        status, info48 = self.read_data(CMD_GET_INFO, 0x30, arg1=0)
        if status != STATUS_SUCCESS or len(info48) < 16:
            self.close()
            raise FkProtocolError("Failed to read device handshake metadata.", code=-4)

        self.fw_version = struct.unpack_from("<H", info48, 0)[0]
        self.oem_license = struct.unpack_from("<I", info48, 8)[0]

        proto_flag = struct.unpack_from("<H", info48, 0x0C)[0]
        if proto_flag == 0x103:
            self.block_size = 0x200

        if self.fw_version >= 0x104:
            cfg_status, cfg_bytes = self.read_data(CMD_GET_INFO, 0x800, arg1=1)
            if cfg_status == STATUS_SUCCESS and cfg_bytes:
                self.comm_id = _parse_comm_interface_id(cfg_bytes)
        else:
            self.comm_id = "10"

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def enable_device(self, enabled: bool) -> bool:
        status, _ = self.send_command(CMD_ENABLE_DEVICE, arg1=1 if enabled else 0)
        return status == STATUS_SUCCESS

    def get_device_status(self, status_index: int) -> int:
        status, val = self.send_command(CMD_GET_STATUS, arg1=status_index)
        if status != STATUS_SUCCESS:
            return 0
        return val

    def get_product_info(self) -> Dict[str, str]:
        status, buf = self.read_data(CMD_GET_PRODUCT_DATA, 0x100, arg1=0)
        if status != STATUS_SUCCESS or len(buf) < 0x80:
            return {"product": "", "serial": ""}

        def read_cstr(offset: int) -> str:
            if offset >= len(buf):
                return ""
            chunk = buf[offset : offset + 32].split(b"\x00", 1)[0]
            txt = chunk.decode("ascii", errors="ignore").strip()
            return "".join(ch for ch in txt if ch.isprintable())

        # Product/model & serial slots inside the 256-byte C3 block (CIF11-CIF15).
        candidates = [read_cstr(off) for off in range(0, min(len(buf), 224), 32)]
        non_empty = [c for c in candidates if c]
        product = read_cstr(0x60) or (non_empty[0] if non_empty else "")
        serial = read_cstr(0x20) or (non_empty[1] if len(non_empty) > 1 else "")
        return {"product": product, "serial": serial}

    def read_all_user_ids(self) -> List[int]:
        if self.comm_id == "10":
            total = sum(self.get_device_status(idx) for idx in (3, 4, 9, 10, 40))
            rec_len = 8
        elif self.comm_id == "15":
            total = self.get_device_status(2) + self.get_device_status(1)
            rec_len = 10
        else:
            total = self.get_device_status(2) + self.get_device_status(1)
            rec_len = 8

        if total <= 0:
            return []

        byte_len = total * rec_len
        status, data = self.read_data(CMD_READ_USER_IDS, byte_len, arg1=byte_len)
        if status != STATUS_SUCCESS or not data:
            return []

        seen = set()
        ids: List[int] = []
        for off in range(0, len(data) - (rec_len - 1), rec_len):
            enroll_no = struct.unpack_from("<I", data, off)[0]
            if enroll_no > 0 and enroll_no not in seen:
                seen.add(enroll_no)
                ids.append(enroll_no)
        return ids

    def get_user_name(self, enroll_no: int) -> str:
        # CIF11_1 / CIF11_2 / CIF15 direct short username read (cmd 0xC7, 14 bytes UTF-16LE).
        if self.comm_id in ("11_1", "11_2", "15"):
            status, buf = self.read_data(CMD_GET_USER_NAME_SHORT, 0x0E, arg1=enroll_no)
            if status == STATUS_SUCCESS and buf:
                return _decode_utf16le_name(buf)

        # CIF14 / CIF14_1 short username read (cmd 0xC7, 20 bytes).
        if self.comm_id in ("14", "14_1"):
            status, buf = self.read_data(CMD_GET_USER_NAME_SHORT, 0x14, arg1=enroll_no)
            if status == STATUS_SUCCESS and buf:
                return _decode_utf16le_name(buf)

        # CIF11 64-byte UserInfo query (cmd 0xE8, name starts at +0x11, null-terminated UTF-16LE).
        if self.comm_id == "11":
            req = bytearray(0x40)
            struct.pack_into("<H", req, 0x10, 0x30 << 9 | 0x14)
            status, buf = self.write_read_data(CMD_GET_USER_INFO, bytes(req), 0x40, arg1=enroll_no)
            if status == STATUS_SUCCESS and len(buf) >= 0x1F:
                name = _decode_utf16le_name(buf[0x11:])
                if name:
                    return name

        # CIF10 / CIF12 / CIF12_1 / CIF12_2 184/516-byte UserInfo (cmd 0xE8, name at +0x10).
        if self.comm_id in ("10", "10_1", "12", "12_1", "12_2"):
            req = bytearray(0xB8)
            struct.pack_into("<II", req, 0, 0xB8, 2)
            status, buf = self.write_read_data(CMD_GET_USER_INFO, bytes(req), 0xB8, arg1=enroll_no)
            if status == STATUS_SUCCESS and len(buf) >= 0x90:
                name = _decode_utf16le_name(buf[0x10:0x90])
                if name:
                    return name

        # Fallback probe across cmd 0xC7 if firmware differs from its advertised comm_id.
        status, buf = self.read_data(CMD_GET_USER_NAME_SHORT, 0x0E, arg1=enroll_no)
        if status == STATUS_SUCCESS and buf:
            return _decode_utf16le_name(buf)
        return ""

    def read_general_logs(self, new_only: bool = False) -> List[Dict[str, Any]]:
        count = self.get_device_status(STATUS_IDX_NEW_LOG if new_only else STATUS_IDX_ALL_LOG)
        if count <= 0:
            return []

        rec_size = 20 if self.comm_id in ("11_2", "12_1", "14_1", "15") else 12
        cmd = CMD_LOAD_NEW_LOGS if new_only else CMD_LOAD_ALL_LOGS
        byte_len = count * rec_size
        status, raw = self.read_data(cmd, byte_len, arg1=byte_len)
        if status != STATUS_SUCCESS or not raw:
            return []

        if new_only:
            self.send_command(CMD_MARK_LOGS_READ, arg1=2)

        decoder = _decode_log_record_cif10 if self.comm_id in ("10", "10_1") else _decode_log_record_cif11
        punches: List[Dict[str, Any]] = []
        for off in range(0, len(raw) - (rec_size - 1), rec_size):
            decoded = decoder(raw[off : off + rec_size])
            if decoded is None and decoder is _decode_log_record_cif11 and rec_size == 12:
                decoded = _decode_log_record_cif10(raw[off : off + rec_size])
            if decoded is None:
                continue
            emp_id, verify_mode, in_out_mode, timestamp = decoded
            punches.append(
                {
                    "emp_id": emp_id,
                    "verify_mode": verify_mode,
                    "in_out_mode": in_out_mode,
                    "timestamp": timestamp,
                }
            )
        return punches


def test_device(
    host: str,
    port: int = 5005,
    machine_no: int = 1,
    password: int = 0,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    with FkTcpClient(host=host, port=port, machine_no=machine_no, password=password, timeout=timeout) as dev:
        info = dev.get_product_info()
        return {
            "ok": True,
            "transport": "native-tcp",
            "comm_id": dev.comm_id,
            "fw_version": hex(dev.fw_version),
            "product": info.get("product", ""),
            "serial": info.get("serial", ""),
        }


def fetch_employees_and_punches(
    host: str,
    port: int = 5005,
    machine_no: int = 1,
    password: int = 0,
    new_only: bool = False,
) -> Dict[str, Any]:
    with FkTcpClient(host=host, port=port, machine_no=machine_no, password=password, timeout=8.0) as dev:
        warnings: List[str] = []
        dev.enable_device(False)
        try:
            employees: Dict[str, str] = {}
            try:
                user_ids = dev.read_all_user_ids()
                for uid in user_ids:
                    employees[str(uid)] = dev.get_user_name(uid)
            except Exception as exc:
                warnings.append(f"Could not load complete user list: {exc}")

            punches = dev.read_general_logs(new_only=new_only)
        finally:
            try:
                dev.enable_device(True)
            except Exception:
                pass

        return {
            "ok": True,
            "transport": "native-tcp",
            "comm_id": dev.comm_id,
            "employees": employees,
            "punches": punches,
            "warnings": warnings,
        }
