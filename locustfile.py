import time
import json
from locust import User, task, between, events
from PREMIUM_user import user_to_app, user_to_gg, redirect

class SocketUser(User):
    # Thời gian nghỉ giữa các lần giả lập User (1-5 giây)
    wait_time = between(1, 5)

    @task
    def full_auth_flow(self):
        name = "Flow_Full_Auth"
        start_time = time.perf_counter()
        
        try:
            # Bước 1: User -> App
            config_raw = user_to_app()
            if not config_raw:
                raise Exception("Step1_AppConfig_Empty")

            # Bước 2: User -> Google
            payload_redirect = user_to_gg(config_raw)
            if not payload_redirect:
                raise Exception("Step2_GoogleAuth_NoPayload")

            # Bước 3: Redirect và nhận Access Token
            # Bây giờ auth_result sẽ là Access Token (string/dict) hoặc None
            auth_result = redirect(payload_redirect)
            
            # Kiểm tra kết quả dựa trên logic mới của bạn
            if auth_result is None:
                # Nếu redirect trả về None, nghĩa là đã rơi vào trường hợp 'else' (thất bại)
                raise Exception("Step3_AuthFailed_CheckTerminalLog")
            
            # Nếu chạy đến đây tức là đã có Access Token thành công
            total_time = (time.perf_counter() - start_time) * 1000
            events.request.fire(
                request_type="Socket/TLS",
                name=name,
                response_time=total_time,
                response_length=len(str(auth_result)), 
                exception=None,
            )

        except Exception as e:
            total_time = (time.perf_counter() - start_time) * 1000
            events.request.fire(
                request_type="Socket/TLS",
                name=name,
                response_time=total_time,
                response_length=0,
                exception=e,
            )