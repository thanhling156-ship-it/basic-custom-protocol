import time
from locust import User, task, between, events
from PREMIUM_user import user_to_app, user_to_gg, redirect

class SocketUser(User):
    # Duy trì khoảng nghỉ để tránh quá tải phía client
    wait_time = between(1, 5)

    @task
    def full_auth_flow(self):
        name = "Flow_Full_Auth"
        start_time = time.perf_counter()
        
        try:
            # Bước 1: User -> App
            config_raw = user_to_app()
            if not config_raw:
                raise Exception("AppConfig_Empty")

            # Bước 2: User -> Google
            payload_redirect = user_to_gg(config_raw)
            if not payload_redirect:
                raise Exception("GoogleAuth_NoPayload")

            # Bước 3: Redirect về App và kiểm tra kết quả trả về
            # Giả sử hàm redirect trả về kết quả xác thực hoặc True/False
            auth_result = redirect(payload_redirect)
            
            # --- PHẦN QUAN TRỌNG: CHỨNG MINH 0 ERROR LÀ THỰC ---
            # Bạn cần kiểm tra giá trị thực tế trả về từ hệ thống
            if auth_result is None:
                raise Exception("FinalAuth_NullResponse")
            
            # Nếu auth_result là một object, hãy kiểm tra một field cụ thể (ví dụ: success=True)
            # if not getattr(auth_result, 'is_authenticated', False):
            #     raise Exception("FinalAuth_LogicFailed")

            # Ghi nhận thành công
            total_time = (time.perf_counter() - start_time) * 1000
            events.request.fire(
                request_type="Socket/TLS",
                name=name,
                response_time=total_time,
                response_length=len(str(auth_result)), # Ghi lại độ dài để theo dõi throughput
                exception=None,
            )

        except Exception as e:
            # Ghi nhận thất bại kèm theo định danh lỗi cụ thể
            total_time = (time.perf_counter() - start_time) * 1000
            events.request.fire(
                request_type="Socket/TLS",
                name=name,
                response_time=total_time,
                response_length=0,
                exception=e,
            )