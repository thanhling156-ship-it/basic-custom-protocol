import socket
import ssl
import secrets
import base64
from cryptography.fernet import Fernet  


def handshake(client: socket.socket) -> bytes | None:
    """
    Dùng TLS thay cho handshake thủ công:
      1. Wrap raw socket → TLS (verify cert CA tự động)
      2. Tạo session_key ngẫu nhiên
      3. Gửi session_key qua kênh TLS (an toàn, thay cho RSA-OAEP thủ công)
      4. Nhận xác nhận OK từ server
      5. Trả về session_key
    """
    # ── Tạo SSL context cho client ────────────────────────────────
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    # Load CA public cert để verify server (thay cho ca_public_key.verify() thủ công)
    context.load_verify_locations("public_key_cert.pem")  # cert của CA (không phải public_key.pem thô)

    # Bắt buộc verify cert server — thay thế đoạn ca_public_key.verify() cũ
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = False  # Tắt nếu dùng IP, bật nếu dùng domain

    try:
        # ── Wrap raw socket → TLS (handshake + verify CA tự động) ─
        tls_sock = context.wrap_socket(
            client,
            server_side=False
        )
        print(f"✅ TLS handshake OK — cipher: {tls_sock.cipher()}")
        print(f"   Server cert CN: {tls_sock.getpeercert()}")

        # ── Tạo session key ─────────────────
        raw_session_key = secrets.token_bytes(32)

        # ── Gửi session_key thẳng qua TLS (không cần RSA-OAEP nữa)
        # TLS channel đã mã hóa sẵn, an toàn như cũ
        tls_sock.sendall(raw_session_key)

        # ── Nhận xác nhận từ server ───────────────────────────────
        ack = tls_sock.recv(2)
        if ack != b"OK":
            raise ValueError(f"Server không xác nhận: {ack}")
        
        raw_socket = tls_sock.unwrap()# trả về raw socket gốc
        

        print(f"✅ Session key đã trao đổi thành công ({len(raw_session_key)} bytes)")
        return raw_session_key, raw_socket

    except ssl.SSLCertVerificationError as e:
        print(f"❌ Cert không hợp lệ (giả mạo server?): {e}")
        return None, None
    except ssl.SSLError as e:
        print(f"❌ TLS lỗi: {e}")
        return None, None
    except Exception as e:
        print(f"❌ Handshake lỗi: {e}")
        return None, None
    
def recv_exact(sock, n: int) -> bytes:
    """Đọc đúng n bytes."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed")
        buf.extend(chunk)
    return bytes(buf)

def login(client_sock: socket.socket) -> bytes | None:
    """
    Dùng TLS chỉ trong bước login:
      1. Wrap raw socket thành TLS (handshake tự động)
      2. Client gửi session_key qua kênh TLS (an toàn)
      3. Server nhận session_key, unwrap TLS
      4. Trả về session_key để dùng tiếp với raw socket
    """
    # ── Tạo SSL context ───────────────────────────────────────────
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile="server_cert.pem",       # certificate do CA ký
        keyfile="server_private_key.pem"  # private key của server
    )
    # (Tuỳ chọn) bắt client phải có cert
    # context.verify_mode = ssl.CERT_REQUIRED
    # context.load_verify_locations("ca_cert.pem")

    try:
        # ── Wrap raw socket → TLS (handshake tự động ở đây) ──────
        tls_sock = context.wrap_socket(
            client_sock,
            server_side=True
        )
        print(f"[Server] TLS handshake OK — cipher: {tls_sock.cipher()}")

        # ── Nhận session_key từ client qua kênh TLS ──────────────
        # Client sẽ gửi đúng 32 bytes (AES-256 key)
        raw_session_key = recv_exact(tls_sock, 32)

        if len(raw_session_key) != 32:
            raise ValueError(f"Sai độ dài session key: {len(raw_session_key)}")

        print(f"[Server] Nhận session key thành công ({len(raw_session_key)} bytes)")

        # ── Xác nhận lại với client ───────────────────────────────
        tls_sock.sendall(b"OK")

        # ── Unwrap TLS, trả raw socket về như cũ ─────────────────
        raw_socket = tls_sock.unwrap() # trả về raw socket gốc (nếu cần dùng tiếp)

        return raw_session_key, raw_socket

    except ssl.SSLError as e:
        print(f"[Server] TLS lỗi: {e}")
        return None
    except Exception as e:
        print(f"[Server] Login lỗi: {e}")
        return None    
    
