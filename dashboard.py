from flask import Flask, request, jsonify
from flask_socketio import SocketIO

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

log_data = []  # keep logs in memory

@app.route('/add_log', methods=['POST'])
def add_log():
    row = request.json.get('row')
    if row:
        log_data.append(row)
        socketio.emit('new_log', row)
    return '', 200

@app.route('/logs')
def get_logs():
    return jsonify(log_data[-100:])  # return last 100 entries

@app.route('/')
def index():
    return open('index.html').read()

@socketio.on('connect')
def test_connect():
    print("Client connected")

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000, debug=True, use_reloader=False)
