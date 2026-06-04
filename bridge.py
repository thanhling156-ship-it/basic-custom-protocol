from flask import Flask, request, jsonify

app = Flask(__name__)

# Biến toàn cục để lưu trữ token trong bộ nhớ (RAM)
stored_token = "No token available yet"

@app.route('/push-token', methods=['POST'])
def push_token():
    """Endpoint để PREMIUM_user.py gửi token lên"""
    global stored_token
    data = request.get_json()
    
    if not data or 'token' not in data:
        return jsonify({"status": "error", "message": "Missing token field"}), 400
    
    stored_token = data['token']
    return jsonify({"status": "success", "message": "Token updated successfully"})

@app.route('/token', methods=['GET'])
def get_token():
    """Endpoint để Laptop (Postman) gọi lấy token"""
    global stored_token
    return jsonify({"token": stored_token})

if __name__ == '__main__':
    # Chạy trên port 6666 và expose ra toàn mạng LAN (0.0.0.0)
    app.run(host='0.0.0.0', port=6666, debug=True)