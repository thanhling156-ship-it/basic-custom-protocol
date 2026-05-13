import struct
import time

import json
import struct
import time

def send_packet(sock, data):
    """
    Chuyển đổi mọi loại dữ liệu sang bytes và gửi qua socket với header 4-byte độ dài.
    """
    # 1. Chuyển đổi mọi loại dữ liệu về bytes
    if not isinstance(data, bytes):
        if isinstance(data, str):
            # Nếu là string, encode trực tiếp
            data_bytes = data.encode('utf-8')
        else:
            # Nếu là dict, list, int, float... chuyển sang JSON string rồi encode
            try:
                data_bytes = json.dumps(data).encode('utf-8')
            except (TypeError, ValueError) as e:
                raise ValueError(f"Dữ liệu không thể chuyển đổi sang JSON: {e}")
    else:
        # Nếu đã là bytes thì giữ nguyên
        data_bytes = data

    # 2. Tính toán độ dài và tạo header (4 bytes, Big-endian)
    length = len(data_bytes)
    header = struct.pack('>I', length)

    # 3. Gửi toàn bộ gói tin (Header + Payload)
    sock.sendall(header + data_bytes)

def recv_packet(sock):
    header = sock.recv(4)
    if not header:
        return None
    length = struct.unpack('>I', header)[0]
    
    chunks = []
    bytes_received = 0
    while bytes_received < length:
        chunk = sock.recv(min(length - bytes_received, 4096)) 
        if not chunk:
            raise RuntimeError("Kết nối bị ngắt quãng")
        chunks.append(chunk)
        bytes_received += len(chunk)
    return b"".join(chunks)

def create_response(status="success", code=200, data=None, error=None, message=None):
    """
    Tạo cấu trúc Dictionary chuẩn cho toàn bộ Project.
    """
    response = {
        "status": status,
        "code": code,
        "timestamp": int(time.time())
    }
    
    if status == "success":
        # Nếu thành công, đóng gói dữ liệu vào key 'data'
        response["data"] = data if data is not None else {}
    else:
        # Nếu thất bại, trả về mã lỗi và thông điệp
        response["error"] = error if error else "UNKNOWN_ERROR"
        response["message"] = message if message else "Đã có lỗi xảy ra."
        
    return response

class InternalAuthError(Exception):
    def __init__(self, response):
        self.response = response

""" Response mẫu khi thành công:
{
    "status": "success",
    "code": 200,
    "timestamp": 1715505389,
    "data": {
        "user": "Hantea"
    }
}
"""

""" Response mẫu khi có lỗi:
{
    "status": "error",
    "code": 400,
    "timestamp": 1715505412,
    "error": "INVALID_INPUT",
    "message": "Email không hợp lệ."
}
"""