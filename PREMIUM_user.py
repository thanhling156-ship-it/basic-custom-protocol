from tool import send_packet, recv_packet, create_response, InternalAuthError
import socket
import json
import time
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.fernet import Fernet
import secrets
import base64
from key_blinding import create_blinded_public_key, sign_to_jwt
from ssl_custom import handshake, login
import requests
USER_CONFIG = {
    "APP_HOST": "127.0.0.1",
    "APP_PORT": 8888
}
BRIDGE_URL = "http://127.0.0.1:6666/push-token"
def push_token_to_bridge(token_value):
    """Hàm gửi token lên bridge.py"""
    payload = {
        "token": token_value
    }
    
    try:
        # Gửi request POST kèm data dạng JSON
        response = requests.post(BRIDGE_URL, json=payload)
        
        if response.status_code == 200:
            print(f"[+] Push thành công: {token_value}")
        else:
            print(f"[-] Push thất bại. Mã lỗi: {response.status_code}, Phản hồi: {response.text}")
            
    except requests.exceptions.ConnectionError:
        print("[-] Không thể kết nối tới bridge.py. Hãy đảm bảo bridge.py đang chạy.")

def make_hs256_key(raw_key: bytes):
    # raw_key is a base64 urlsafe-encoded bytes value from Fernet
    # return a simple string key suitable for HS256 in PyJWT
    return raw_key.decode('ascii')

def user_to_app():
    """Bước 1: Kết nối App để lấy cấu hình đăng nhập."""
    user_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        user_sock.connect((USER_CONFIG["APP_HOST"], USER_CONFIG["APP_PORT"]))
        print("🌐 [USER] Đã kết nối tới App.")

        # Gửi yêu cầu authorize (Hàm tool tự xử lý dict -> json -> bytes)
        send_packet(user_sock, {"type": "authorize"})

        raw = recv_packet(user_sock)
        if not raw:
            raise InternalAuthError(create_response(status="failure", message="Không nhận được phản hồi từ App."))
            
        config = json.loads(raw.decode('utf-8'))
        print(f"📥 [USER] Nhận cấu hình từ App: {config}")
        
        return config # Trả về dict cấu hình

    except Exception as e:
        print(f"❌ [USER] Lỗi tại Step 1: {e}")
        return None
    finally:
        user_sock.close()

def user_login(client_ssl: socket.socket, config) -> bytes | None:
    
    try:
        raw_session_key, client = handshake(client_ssl)
        base64_key      = base64.urlsafe_b64encode(raw_session_key)
        cipher_suite    = Fernet(base64_key)  # dùng về sau
    
        # --- 4. GỬI THÔNG TIN ĐĂNG NHẬP ---
        username = input("Nhập username: ")
        password = input("Nhập password: ")

        encrypted_password = cipher_suite.encrypt(password.encode('utf-8'))

        blinded_public_key = create_blinded_public_key(raw_session_key) # Tạo blinded public key để gửi cho Google trong bước tiếp theo, Google sẽ dùng nó để khôi phục public key và xác thực JWT mà user tạo ra bằng private key phần cứng

        # Gửi thông tin cá nhân
        payload = {
            "username": username,   
            "encrypted_password": encrypted_password.decode('utf-8'),
            "state": config.get("state"),
            "device_public_key": blinded_public_key.hex() # Gửi dưới dạng hex string để dễ truyền qua mạng, Google sẽ nhận và chuyển lại thành bytes để khôi phục public key
        }
        token = jwt.encode(payload, make_hs256_key(base64_key), algorithm='HS256')
        send_packet(client, token) # Gửi token đã mã hóa sang Google để Google giải mã và xử lý tiếp
        print(f"[USER] Đã gửi thông tin đăng nhập và blinded public key đến Google. Đang đợi phản hồi từ Google...")
    
        return make_hs256_key(base64_key), client # Trả về token (str) và session key (str)
    except Exception as e:
        print(f"❌ Lỗi xử lý: {e}")

def user_to_gg(config):
    """
    auth_config = {
        "google_host": "localhost",
        "google_port": 9999,
        "client_id": "APP_HAN_2026",
        "redirect_uri": "localhost:8888/callback",
        "type": "AUTHORIZATION",
        "state": state
    }
    """
    """Sử dụng dữ liệu trong config để kết nối tới Google Server."""
    if not config:
        return
    print(f"\n[STEP 2] Đang chuyển hướng sang Google...")

    gg_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Kết nối dựa trên thông tin nhận được từ App # localhost và port 9999
        gg_sock.connect((config['google_host'], config['google_port']))
        print(f"[STEP 2] Đã kết nối thành công tới GOOGLE tại {config['google_port']}.")

        send_packet(gg_sock, json.dumps({"type": config.get("type")})) # Gửi loại yêu cầu đầu tiên để Google biết đây là bước nào trong quy trình
        session_key, client = user_login(gg_sock,config)
        gg_sock = client # Sử dụng raw socket sau handshake TLS để tiếp tục giao tiếp với Google
        del config["state"] 
        # Gửi thông tin chung
        send_packet(gg_sock, json.dumps(config)) # Gửi auth_config

        # Nhận gói tin redirect từ Google
        redirect_raw = recv_packet(gg_sock)
        redirect_full_data = json.loads(redirect_raw.decode('utf-8'))
        status = redirect_full_data.get("status")
        if status != "success":
            timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
            print(f"❌ [USER] Google từ chối đăng nhập | Lúc: {timestamp}")
            return None # Lỗi độc lập ở User
        """
        redirect = {
            status="success",
            code=200,
            data={
                "token": token_sent,
                "redirect_uri": redirect_uri
            }
        }
        """
        redirect_data = redirect_full_data.get("data")
        token_session = redirect_data.get("token")
        redirect_uri = redirect_data.get("redirect_uri")
        """payload = {
            "auth_code" : auth_code,
            "state" : state,
            "issuer": iss
        }
        """
        # Vì đã ký bằng session key của riêng google và user nên k thể gửi lại session key đó cho app để app xác thực
        # kiểm tra token để lấy payload
        payload = jwt.decode(token_session, session_key, algorithms=["HS256"])
        
        #ghép thêm direct_uri vào payload
        payload["redirect_uri"] = redirect_uri
        print(f"\n[STEP 2] Nhận payload từ Google: {payload}")
        return payload # Trả về payload đã giải mã để chuẩn bị gửi sang App
    except Exception as e:
        print(f"[ERROR] Google: {e}")
        return None
    finally:
        gg_sock.close() # Đảm bảo đóng kết nối trong mọi trường hợp

def redirect(payload):
    # Mở một kết nối mới tới App để gửi payload redirect từ Google về App
    app_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        target = payload.get("redirect_uri")
        app_sock.connect(('localhost', 8888)) #Lấy thông tin từ redirect_uri trong payload để kết nối về App
        del payload["redirect_uri"] # Xóa redirect_uri trong payload vì App k cần, chỉ cần token chứa thông tin user là đủ
        send_packet(app_sock, json.dumps({"type": "exchange_code"})) # Gửi loại yêu cầu đầu tiên để App biết đây là bước nào trong quy trình

        # Sign premium token using device private key PEM with RS256
        premium_token = sign_to_jwt(payload)
        print(f"\n Premium token là: {premium_token}") # In ra token Premium để debug, token này sẽ được gửi sang App và App sẽ gửi sang Google để Google giải mã và xử lý tiếp
        """payload = {
            "auth_code" : auth_code,
            "state" : state,
            "issuer": iss
        }
        """

        send_packet(app_sock, premium_token) # Gửi payload redirect từ Google về App
        print(f"[STEP 3] Payload đã được gửi về App.")

        response = recv_packet(app_sock)
        response_data = json.loads(response.decode('utf-8'))
        status = response_data.get("status")
        data = response_data.get("data")
        if status == "success":
            print(f"[STEP 3] App đã xác thực token thành công và trả về: {data.get('access_token')}")
            push_token_to_bridge(data.get("access_token")) # Gửi token sang bridge để bridge lưu vào RAM và chờ Laptop (Postman) gọi lấy
            return data.get("access_token") # Trả về access token nếu thành công
        else:
            print(f"[STEP 3] App xác thực token thất bại và trả về lỗi: {data.get('error')} - {data.get('message')}")
            return None # Trả về None nếu thất bại

    except Exception as e:
        print(f"[ERROR] Redirect: {e}")   
    finally:
        app_sock.close() # Đóng kết nối sau khi gửi xong     

if __name__ == "__main__":
    config_received = user_to_app()

    if config_received:
        payload_redirect  = user_to_gg(config_received)
        
        if payload_redirect :
            redirect(payload_redirect)  