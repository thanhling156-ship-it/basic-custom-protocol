import hashlib
import jwt # Đảm bảo đã cài đặt: pip install pyjwt cryptography
from ecdsa import SECP256k1, SigningKey, VerifyingKey
from ecdsa.ellipticcurve import Point
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import secrets

"""
nhưng nó có 1 điểm cộng của pubsess, đó là mặc dù publickey là tĩnh, nhưng user chỉ cần giữ cái gốc sk thôi, thì bình thường là 1 cặp khóa, sau đó gửi publickey lên

Nhưng giờ chỉ cần sk root thôi, và với mỗi session key thì cái publickey lại có 1 lớp vỏ khác nhau

Kiểu nó gọn nhẹ hơn ý

Đảm bảo tính ẩn danh và user cũng k cần quan tâm đến public key của mình nữa, chỉ cần giữ private key và session key là đủ để tạo ra public session key rồi gửi lên Google, Google sẽ giải mã và lấy được public key gốc để xác thực
"""

"""
Thêm nữa: tức là vì  cả hai đều gửi cùng 1 pubsess, nhưng do 2 sessionkey khác nhau nên cái pubkey cần sẽ khác nhau, từ đó tách biệt hoàn toàn

Ngăn chặn việc Race Condition vì blinding như thế thì sẽ ngăn chặn trong việc là user sẽ k thể login do hacker lấy public key để login lên trước
"""
# Khóa gốc mô phỏng trong phần cứng
_HARDWARE_PRIVATE_KEY_INT = secrets.randbits(256)

def create_blinded_public_key(ss_bytes):
    """Công thức: Pubsess = (SK + ss) * G"""
    curve = SECP256k1
    G = curve.generator
    order = curve.order
    ss_val = int.from_bytes(ss_bytes, 'big')
    
    blinded_scalar = (_HARDWARE_PRIVATE_KEY_INT + ss_val) % order
    pubsess_point = blinded_scalar * G
    return pubsess_point.to_bytes()

def sign_to_jwt(payload_dict):
    """
    Sử dụng jwt.encode để ký và tạo token.
    Đầu vào: Dictionary chứa dữ liệu (ví dụ: {"user": "admin", "amount": 100})
    """
    # 1. Tạo private key bằng `cryptography` từ số nguyên, xuất ra PEM PKCS8
    private_key = ec.derive_private_key(_HARDWARE_PRIVATE_KEY_INT, ec.SECP256K1())
    sk_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    # 2. Tạo JWT token với thuật toán phù hợp với secp256k1 (ES256K)
    token = jwt.encode(payload_dict, private_key, algorithm="ES256K")
    return token

def derive_public_key_from_blinded(pubsess_bytes, ss_bytes):
    """Giải ngược tìm Public Key gốc: PK = Pubsess - (ss * G)"""
    curve = SECP256k1
    G = curve.generator
    pubsess_point = Point.from_bytes(curve.curve, pubsess_bytes)
    ss_val = int.from_bytes(ss_bytes, 'big')
    
    ss_point = ss_val * G
    pk_derived_point = pubsess_point + (-ss_point)

    vk_obj = VerifyingKey.from_public_point(pk_derived_point, curve=curve)
    
    return vk_obj.to_string() # Trả về VerifyingKey object để dễ dàng sử dụng với jwt.decode

def verify_jwt(pk_bytes, token):
    """
    Sử dụng jwt.decode để xác thực token bằng Public Key đã khôi phục.
    """
    try:
        # Chuyển VerifyingKey object sang định dạng PEM
        pk_obj = VerifyingKey.from_string(pk_bytes, curve=SECP256k1)
        pk_pem = pk_obj.to_pem()
        
        # Giải mã và xác thực
        decoded_payload = jwt.decode(token, pk_pem, algorithms=["ES256K"])
        return decoded_payload # Dictionary chứa dữ liệu gốc nếu xác thực thành công
    except jwt.exceptions.InvalidSignatureError:
        print("Lỗi: Chữ ký không khớp với Public Key khôi phục!")
        return None
    except Exception as e:
        print(f"Lỗi xác thực: {e}")
        return None
"""
# --- Demo quy trình ---
if __name__ == "__main__":
    # Dữ liệu ban đầu
    session_key = hashlib.sha256(b"secret_session_key").digest()
    data_to_sign = {
        "action": "transfer_money",
        "amount": 500,
        "currency": "USD"
    }

    # 1. User tạo Blinded Public Key (gửi cho Google/Server trước đó)
    blinded_pub = create_blinded_public_key(session_key)

    # 2. User tạo JWT bằng Private Key trong phần cứng
    token = sign_to_jwt(data_to_sign)
    print(f"JWT Token đã tạo:\n{token}\n")

    # 3. Phía Server: Khôi phục Public Key từ thông tin đã có
    recovered_pk = derive_public_key_from_blinded(blinded_pub, session_key)

    # 4. Phía Server: Xác thực JWT bằng Public Key vừa khôi phục
    result = verify_jwt(recovered_pk, token)

    if result:
        print("Xác thực JWT thành công!")
        print("Dữ liệu nhận được:", result)
    else:
        print("Xác thực thất bại.")

"""        
"""
Công thức toán học "biến hình"
Hãy gọi:

SK: Private Key của bạn (một số nguyên bí mật - đây là A của bạn).

ss: Session Key (một số nguyên).

G: Generator - Điểm gốc của hệ thống (đây là "cầu nối" để chuyển từ số thành điểm).

Quy trình sẽ diễn ra như sau:

Phía User (Tạo Public Session từ chính Private Key):
Thay vì chỉ cộng thuần túy, bạn thực hiện phép cộng trong không gian bí mật rồi "chiếu" nó lên không gian công khai:

Công thức: Pubsess = (SK + ss) * G
(Ở đây, Public Session là một điểm trên đường cong, hoàn toàn công khai).

Phía Google (Giải ngược để tìm ra Public Key):
Google cầm Public Session và Session Key, thực hiện phép trừ nhưng là trừ ở không gian điểm:

Công thức: A' = Pubsess - (ss * G)
(Ở đây, A' chính là Public Key tương ứng với Private Key của bạn).
"""