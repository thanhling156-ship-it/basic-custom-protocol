
import secrets
import socket
import pandas as pd

import jwt
from tool import send_packet, recv_packet, create_response, InternalAuthError
import json
import threading
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.fernet import Fernet
import time
import base64
from ssl_custom import handshake, login

SECRET_KEY = "ShopeeSieuBaoMatChuanMicroservice2026"
df_shopee = pd.read_json('shopee_accounts.json')
session_list = {} # Sử dụng dict để lưu {state: {"issuer": "..."}}
#Lưu trữ session của client, có thể dùng để quản lý nhiều user cùng lúc

# Đặt ở đầu file PREMIUM_app.py
APP_CONFIG = {
    "GOOGLE_HOST": "127.0.0.1",
    "GOOGLE_PORT": 9999,
    "CLIENT_ID": "APP_HAN_2026",
    "REDIRECT_URI": "localhost:8888/callback",
    "ISSUER": "Google",
    "APP_IDENTITY": "appHan2026@domain.com",
    "APP_SECRET": "12345678"
}

def generate_light_token(payload):
    access_token = jwt.encode(payload, SECRET_KEY.encode('utf-8'), algorithm="HS256")
    return access_token

def app_login(client_ssl):
    try:
        raw_session_key, client = handshake(client_ssl) 
        base64_key = base64.urlsafe_b64encode(raw_session_key)
        cipher_suite = Fernet(base64_key) 
    
        # --- GỬI THÔNG TIN ĐĂNG NHẬP (Lấy từ Config) ---
        username = APP_CONFIG["APP_IDENTITY"]
        password = APP_CONFIG["APP_SECRET"]

        # Mã hóa mật khẩu bằng session key vừa tạo
        encrypted_password = cipher_suite.encrypt(password.encode('utf-8'))

        # Gửi gói tin bảo mật
        send_packet(client, username) 
        send_packet(client, encrypted_password) 
        
        return cipher_suite, client 
    except Exception as e:
        print(f"❌ Lỗi xử lý đăng nhập App: {e}")

def direct_to_authorization_server(client_sock): 
    # 1. Tạo state ngẫu nhiên cho mỗi phiên (giữ nguyên logic bảo mật)
    state = secrets.token_urlsafe(16) 
    
    # 2. Lưu metadata vào session_list bằng cách dùng cấu hình ISSUER
    session_list[state] = {"issuer": APP_CONFIG["ISSUER"]} 
    
    # 3. Đóng gói config gửi cho User, lấy từ APP_CONFIG
    auth_config = {
        "google_host": APP_CONFIG["GOOGLE_HOST"],
        "google_port": APP_CONFIG["GOOGLE_PORT"],
        "client_id": APP_CONFIG["CLIENT_ID"],
        "redirect_uri": APP_CONFIG["REDIRECT_URI"],
        "type": "AUTHORIZATION",
        "state": state
    }
    
    # 4. Gửi packet và đóng kết nối
    send_packet(client_sock, json.dumps(auth_config)) 
    client_sock.close()
             
# Hàm phụ => Phải return dữ liệu để gửi cho User    
def connect_to_google(token_sent): # Connect riêng với Google để gửi token và nhận thông tin user đã được xác thực
    # 1. Tạo socket và kết nối đến Google
    gg_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        gg_sock.connect((APP_CONFIG["GOOGLE_HOST"], APP_CONFIG["GOOGLE_PORT"]))
        send_packet(gg_sock, json.dumps({"type": "EXCHANGE_CODE"}))

        # 2. Login bình thường
        cipher_suite, client = app_login(gg_sock)
        gg_sock = client # Sử dụng raw socket sau handshake TLS để tiếp tục giao tiếp với Google

        # 3. Gửi premium token đã nhận được từ client đến Google để Google xác thực và trả về thông tin user
        send_packet(gg_sock, token_sent)

        # 4. Dùng session key để giải mã thông tin

        
        response = recv_packet(gg_sock)
        full_response = json.loads(response.decode('utf-8'))
        status = full_response.get("status")
        if status != "success":
            timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())
            print(f"❌ [APP] Google từ chối token EXCHANGE_CODE | Lúc: {timestamp}")
            return response # Gửi trực tiếp lỗi từ Google về cho User để User biết lý do thất bại (ví dụ token hết hạn, token giả mạo, v.v.)
        data = full_response.get("data", {})
        encrypted_info_str = data.get("encrypted_info")
        decrypted_payload = cipher_suite.decrypt(encrypted_info_str.encode('utf-8')).decode('utf-8')
        payload_json = json.loads(decrypted_payload)

        """
        access_token_payload = {
            "iss": "Google",                               # Khẳng định nguồn gốc
            "username": user_info["username"],             # Ràng buộc thiết bị đã ký bước trước
            "aud": "APP_HAN_2026",                         # Ràng buộc app đã đăng ký
            "email": email,
            "subId": subId,
            "iat": int(time.time()),                       # Thời điểm phát hành
            "exp": int(time.time()) + 3600                 # Hết hạn sau 1 giờ
        }
        """

        subId = payload_json.get("subId")
        # 1. Lọc dữ liệu theo subId
        ket_qua = df_shopee[df_shopee['subId'] == subId]

        # 2. Kiểm tra xem DataFrame kết quả có rỗng hay không
        if ket_qua.empty:
            print(f"❌ [APP] Không tìm thấy thông tin người dùng trên Google cho subId: {subId}")
        else:
            # 3. Nếu có dữ liệu, lúc này mới an toàn để lấy dòng đầu tiên
            hang_lay_ra = ket_qua.iloc[0]
            # Lập acc mới cho user này trên hệ thống của App nếu cần thiết, hoặc trả về lỗi tùy theo chính sách của App


        email = hang_lay_ra["email"]
        id = hang_lay_ra["id"]
        role = hang_lay_ra["role"]

        payload = {
            "aud": APP_CONFIG["CLIENT_ID"],
            "id": id,
            "email": email,
            "role": role,
            "exp": time.time() + 3600
        }
        
        access_token = generate_light_token(payload)
        result = create_response(
            status="success",
            code=200,
            data={"access_token": access_token}
        )
        return result 
    except Exception as e:
        print(f"❌ [APP] Error connecting to Google: {e}")
    finally:
        gg_sock.close()

def exchange_code(client_sock): #client_sock của User
    """payload = {
    "auth_code" : auth_code,
    "state" : state,
    "issuer": iss
    }
    """
    try:
        token_receive = recv_packet(client_sock)
        # Decode without verification (App forwards token to Google for verification)
        payload = jwt.decode(token_receive.decode('utf-8'), options={"verify_signature": False})

        state = payload.get("state")
        iss_in_token = payload.get("issuer")
        # 1. Kiểm tra xem state có tồn tại trong danh sách phiên không
        if state not in session_list:
            print(f"❌ [APP] State không hợp lệ: {state}")
            res = create_response(status="failure", code=403, error="INVALID_STATE", message="Phiên làm việc không tồn tại.")
            raise InternalAuthError(res)
        
        session_data = session_list[state]
        expected_issuer = session_data.get("issuer")

        # 3. Kiểm tra chéo Issuer: iss trong token phải khớp với iss lúc khởi tạo
        if iss_in_token != expected_issuer:
            print(f"❌ [APP] Issuer mismatch! Expected: {expected_issuer}, Got: {iss_in_token}")
            res = create_response(status="failure", code=401, error="ISSUER_MISMATCH", message="Nguồn xác thực không khớp.")
            raise InternalAuthError(res)
        del session_list[state]

        access_token = connect_to_google(token_receive) # Kết nối với Google để xác thực token và lấy thông tin user

        send_packet(client_sock,access_token) 
        # Gửi token chứa thông tin user về User
    except InternalAuthError as e:
        # NƠI GỬI LỖI TẬP TRUNG
        send_packet(client_sock, e.response)
        return 
    except Exception as e:
        print(f"🔥 [APP] Lỗi hệ thống tại exchange_code: {e}")
    finally:
        client_sock.close()   


def handle_client(client_sock, address):
    try:
        request = recv_packet(client_sock) #Nhận request từ client
        request_data = json.loads(request.decode('utf-8'))
        request_type = request_data.get("type") #lấy type để biết client muốn gì
        if request_type == "authorize":
            direct_to_authorization_server(client_sock) #Gửi client đến authorization server để lấy code
        elif request_type == "exchange_code":
            exchange_code(client_sock) #Nhận code từ client và gửi đến authorization server để lấy token
    except Exception as e:
        print(f"Error handling client {address}: {e}")   


def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('0.0.0.0', 8888))#Create with IP = 8888 va accept all IP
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