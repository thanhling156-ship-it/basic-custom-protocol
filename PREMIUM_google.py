import ssl
import pandas as pd

import jwt
from tool import send_packet, recv_packet, create_response, InternalAuthError
import socket
import json
import threading
import uuid
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet
import time
import base64
from key_blinding import derive_public_key_from_blinded, verify_jwt
from ssl_custom import handshake, login

def make_hs256_key(raw_key: bytes):
    """
    Chuyển đổi key về định dạng an toàn để làm Secret cho JWT.
    """
    # Nếu key là 32 bytes nhị phân (có thể chứa ký tự lạ như 0xcc)
    # Chúng ta phải đưa nó về dạng Base64 (chỉ gồm chữ và số) trước khi decode
    if len(raw_key) == 32:
        return base64.urlsafe_b64encode(raw_key).decode('ascii')
    
    # Nếu nó đã là Base64 sẵn (độ dài thường là 44), thì cứ thế decode
    try:
        return raw_key.decode('ascii')
    except UnicodeDecodeError:
        # Nếu vẫn lỗi, ép nó về Base64 cho chắc chắn
        return base64.urlsafe_b64encode(raw_key).decode('ascii')


df_user = pd.read_json('google_user_accounts.json')

temp_auth_codes = {} # Sổ cái: { auth_code: {username: ..., public_key: ...} }
"""
def load_server_keys():
    with open("google_private_key.pem", "rb") as f:
        key_data = f.read()
        google_private_key = serialization.load_pem_private_key(
            key_data,
            password=None
        )
    return google_private_key

def sign_payload(payload):
    google_private_key=load_server_keys()
    signature = google_private_key.sign(
        payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature
"""
def user_login(client_ssl):
    try:
        session_key, client_sock = login(client_ssl)
#Error: session_key is None        
        base64_key = base64.urlsafe_b64encode(session_key) # Chuyển session key thành định dạng phù hợp cho Fernet
        cipher_suite = Fernet(base64_key)
        token_receive = recv_packet(client_sock)
        """
        payload = {
            "username": username,   
            "encrypted_password": encrypted_password,
            "state": state,
            "device_public_key": device_public_key_pem
        }
        """
        login_payload = jwt.decode(token_receive.decode('utf-8'), make_hs256_key(session_key), algorithms=["HS256"])

        #Nhận password từ client và login
        username = login_payload.get("username")
        encrypted_password = login_payload.get("encrypted_password").encode('utf-8') # Lấy encrypted_password và chuyển về bytes để giải mã
        password_bytes = cipher_suite.decrypt(encrypted_password)
        password = password_bytes.decode('utf-8')
        
        print(f"[GOOGLE] User '{username}' đã đăng nhập với pass: {password}")

        ket_qua = df_user[df_user["username"] == username]
        hang_lay_ra = ket_qua.iloc[0]
        if password != hang_lay_ra["password"]:
            print(f"❌ [GOOGLE] Lỗi: Mật khẩu không đúng cho USER: {username}")
            res = create_response(
                status="failure", 
                code=401, 
                error="INVALID_CREDENTIALS", 
                message="Tên đăng nhập hoặc mật khẩu không đúng."
            )
            raise InternalAuthError(res)
        
        state = login_payload.get("state")

        device_public_key = login_payload.get("device_public_key") 
        device_public_key_root = derive_public_key_from_blinded(bytes.fromhex(device_public_key), session_key) # Chuyển từ hex string về bytes để khôi phục public key
        auth_code = str(uuid.uuid4().hex)[:12].upper()
        temp_auth_codes[auth_code] = {
            "username": username,
            "public_key": device_public_key_root.hex() # Lưu public key đã khôi phục để dùng xác thực JWT sau này
        }
        payload_be_signed = {
            "auth_code": auth_code,
            "state": state,
            "issuer": "Google" # Chỉnh sửa tùy theo Server là Google hay Facebook
        }
        token_sent = jwt.encode(payload_be_signed, make_hs256_key(session_key), algorithm="HS256")
        config = recv_packet(client_sock)
        """
        config = {
            "google_host": "localhost",
            "google_port": 9999,
            "client_id": "APP_HAN_2026",
            "redirect_uri": "localhost:8888/callback",
            "type": "AUTHORIZATION"
        }
        """
        config_data = json.loads(config.decode('utf-8'))
        redirect_uri = config_data.get("redirect_uri")

        payload_to_send = create_response(
            status="success",
            code=200,
            data={
                "token": token_sent,
                "redirect_uri": redirect_uri
            }
        )
        send_packet(client_sock, payload_to_send) # Gửi payload redirect từ Google về User
        print(f"[GOOGLE] ✅ Đã liên kết thành công với USER: {username}. Đang đợi nhận chữ ký ...")
    except InternalAuthError as e:
        send_packet(client_sock, e.response)
        return None
    except Exception as e:
        print(f"Error during Google login: {e}")
        return None
    finally:
        client_sock.close()

def exchange_code(client_ssl):
    """ payload = {
            "auth_code" : auth_code,
            "state" : state,
            "issuer": iss
        }
    """
    try:
        session_key, client_sock = login(client_ssl)
        if session_key is None:
            response = create_response(
                status="failure",
                code=401,
                error="SSL_LOGIN_FAILED",
                message="Đăng nhập SSL thất bại."
            )
            raise InternalAuthError(response)
        app_client_id = recv_packet(client_sock).decode('utf-8')
        encrypted_password = recv_packet(client_sock)
        base64_key = base64.urlsafe_b64encode(session_key) # Chuyển session key thành định dạng phù hợp cho Fernet
        cipher_suite = Fernet(base64_key)
        password_bytes = cipher_suite.decrypt(encrypted_password)
        app_password = password_bytes.decode('utf-8')
        # Kiểm tra thông tin đăng nhập của App, nếu không khớp thì có thể do app giả mạo hoặc đã gửi sai thông tin
        token_receive = recv_packet(client_sock)
        # Lấy auth_code từ token để kiểm tra tính hợp lệ, nếu auth_code không tồn tại hoặc đã hết hạn thì trả về lỗi
        payload = jwt.decode(token_receive.decode('utf-8'), options={"verify_signature": False})
    
        print(f"[GOOGLE] Nội dung token nhận được từ User (Thông qua App): {token_receive}")

        auth_code = payload.get("auth_code")

        if auth_code not in temp_auth_codes:
            timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
            print(f"❌ [GOOGLE] Lỗi: Auth Code '{auth_code}' không tồn tại! | Lúc: {timestamp}")
            res = create_response(
                status="failure", 
                code=400, 
                error="INVALID_AUTH_CODE", 
                message="Mã xác thực không hợp lệ."
            )
            raise InternalAuthError(res)
        
        user_info = temp_auth_codes[auth_code] # Sử dụng biến user_info làm biến tạm thời
        del temp_auth_codes[auth_code]
        # Xác thực JWT bằng public key đã khôi phục từ bước trước, nếu không khớp thì có thể do app giả mạo hoặc token đã bị sửa đổi
        device_public_key = user_info.get("public_key") # Đang là hex
        key_bytes = bytes.fromhex(device_public_key)
        decoded = verify_jwt(key_bytes, token_receive)
        user_username = user_info.get("username") 

        if decoded is None:
            timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
            print(f"❌ [GOOGLE] Xác thực chữ ký thất bại cho USER: {user_username} tại EXCHANGE_CODE | Lúc: {timestamp}")
            res = create_response(
                status="failure", 
                code=401, 
                error="Invalid Signature",
                message="Chữ ký không hợp lệ"
            )
            raise InternalAuthError(res)
        
        ket_qua = df_user[df_user["username"] == user_username]
        hang_lay_ra = ket_qua.iloc[0]

        email = hang_lay_ra["email"]
        subId = int(hang_lay_ra["id"])

        access_token_payload = {
            "iss": "Google",                               # Khẳng định nguồn gốc
            "username": user_info["username"],             # Ràng buộc thiết bị đã ký bước trước
            "aud": "APP_HAN_2026",                         # Ràng buộc app đã đăng ký
            "email": email,
            "subId": subId,
            "iat": int(time.time()),                       # Thời điểm phát hành
            "exp": int(time.time()) + 3600                 # Hết hạn sau 1 giờ
        }
        encrypted_bytes = cipher_suite.encrypt(json.dumps(access_token_payload).encode('utf-8'))
        encrypted_info = encrypted_bytes.decode('utf-8')
        final_response = create_response(
            status="success", 
            code=200, 
            data={"encrypted_info": encrypted_info}
        )
        send_packet(client_sock, final_response)
        print(f"✅ [GOOGLE] Đã gửi thông tin user '{user_info['username']}' về cho App.")

    except InternalAuthError as e:
        send_packet(client_sock, e.response)
    except Exception as e:
        print(f"Error during code exchange: {e}")
        send_packet(client_sock, create_response(status="failure", code=500, data={"error": "Internal server error"}))
        return
    finally:
        client_sock.close()

def handle_client(client_sock, address):
    try:
        request = recv_packet(client_sock) #Nhận request từ client
        request_data = json.loads(request.decode('utf-8'))
        request_type = request_data.get("type") #lấy type để biết client muốn gì
        if request_type == "AUTHORIZATION":
            user_login(client_sock) #Gửi client đến authorization server để lấy code
        elif request_type == "EXCHANGE_CODE":
            exchange_code(client_sock) #Nhận code từ client và gửi đến authorization server để lấy token
    except Exception as e:
        print(f"Error handling client {address}: {e}")

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('0.0.0.0', 9999))#Create with IP = 9999 va accept all IP
    server.listen()
    # If no incoming connection within 30 seconds, shut down the server
    print("Server đang chạy và đợi kết nối... (timeout 30s)")

    try:
        while True:
            try:
                client_sock, address = server.accept()
            except socket.timeout:
                print("Không có kết nối trong 30 giây — tắt server.")
                break
            # Tạo thread mới cho mỗi client including function + parameter
            thread = threading.Thread(target=handle_client, args=(client_sock, address))
            thread.start()
            print(f"[ACTIVE CONNECTIONS] {threading.active_count() - 1}")
    finally:
        server.close()

start_server()