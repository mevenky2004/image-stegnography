from flask import Flask, render_template, request, redirect, url_for, session, send_file
from PIL import Image
import io
import os
import sqlite3
from datetime import datetime
from cryptography.fernet import Fernet
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(24)  # Enhanced security

# Configuration
app.config['UPLOAD_FOLDER'] = './static/uploads'
app.config['DATABASE'] = 'messages.db'
app.config['ENCRYPTION_KEY'] = Fernet.generate_key()
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Dummy user credentials (in-memory storage)
USER_CREDENTIALS = {
    "admin": "password123",
    "user": "userpass"
}

# Initialize database
def init_db():
    conn = sqlite3.connect(app.config['DATABASE'])
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS messages
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  sender TEXT NOT NULL,
                  receiver TEXT NOT NULL,
                  message TEXT NOT NULL,
                  image_path TEXT,
                  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                  is_read BOOLEAN DEFAULT 0)''')
    conn.commit()
    conn.close()

# Encryption functions
def encrypt_message(message, key):
    f = Fernet(key)
    return f.encrypt(message.encode())

def decrypt_message(encrypted_message, key):
    f = Fernet(key)
    return f.decrypt(encrypted_message).decode()

# Steganography functions
def encode_message(image, message):
    if image.mode != 'RGB':
        image = image.convert('RGB')
    
    pixels = image.load()
    message_bin = ''.join(format(ord(c), '08b') for c in message) + '1111111111111110'
    
    data_index = 0
    for y in range(image.height):
        for x in range(image.width):
            r, g, b = pixels[x, y]
            if data_index < len(message_bin):
                r = (r & 0b11111110) | int(message_bin[data_index])
                data_index += 1
            if data_index < len(message_bin):
                g = (g & 0b11111110) | int(message_bin[data_index])
                data_index += 1
            if data_index < len(message_bin):
                b = (b & 0b11111110) | int(message_bin[data_index])
                data_index += 1
            pixels[x, y] = (r, g, b)
    
    return image

def decode_message(image):
    pixels = image.load()
    binary_message = ""
    for y in range(image.height):
        for x in range(image.width):
            r, g, b = pixels[x, y]
            binary_message += bin(r)[-1]
            binary_message += bin(g)[-1]
            binary_message += bin(b)[-1]
    
    delimiter = '1111111111111110'
    end_index = binary_message.find(delimiter)
    if end_index == -1:
        raise ValueError("Delimiter not found. No valid message.")
    
    binary_message = binary_message[:end_index]
    decoded_message = ''.join(chr(int(binary_message[i:i+8], 2)) for i in range(0, len(binary_message), 8))
    return decoded_message

# Routes
@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        if username in USER_CREDENTIALS and USER_CREDENTIALS[username] == password:
            session['user'] = username
            return redirect(url_for('steganography'))
        else:
            return render_template('login.html', error="Invalid credentials")
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        if username in USER_CREDENTIALS:
            return render_template('register.html', error="Username already exists")
        USER_CREDENTIALS[username] = password
        return render_template('register_success.html')
    return render_template('register.html')

@app.route('/steganography', methods=['GET', 'POST'])
def steganography():
    if 'user' not in session:
        return redirect(url_for('login'))
    return render_template('steganography.html')

@app.route('/send_message', methods=['GET', 'POST'])
def send_message():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        receiver = request.form['receiver']
        message = request.form['message']
        image_file = request.files.get('image')
        
        if receiver not in USER_CREDENTIALS:
            return render_template('send_message.html', error="Receiver does not exist", users=USER_CREDENTIALS.keys())
        
        image_path = None
        if image_file:
            upload_dir = os.path.join(app.config['UPLOAD_FOLDER'], session['user'])
            os.makedirs(upload_dir, exist_ok=True)
            image_path = os.path.join(upload_dir, f"encoded_{datetime.now().strftime('%Y%m%d%H%M%S')}.png")
            image_file.save(image_path)
        
        # Save message to database
        conn = sqlite3.connect(app.config['DATABASE'])
        c = conn.cursor()
        c.execute('''INSERT INTO messages (sender, receiver, message, image_path)
                     VALUES (?, ?, ?, ?)''',
                  (session['user'], receiver, message, image_path))
        conn.commit()
        conn.close()
        
        return render_template('steganography.html', success="Message sent successfully!")
    
    return render_template('send_message.html', users=USER_CREDENTIALS.keys())

@app.route('/inbox')
def inbox():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect(app.config['DATABASE'])
    c = conn.cursor()
    c.execute('''SELECT id, sender, message, image_path, timestamp, is_read 
                 FROM messages 
                 WHERE receiver = ? 
                 ORDER BY timestamp DESC''', (session['user'],))
    messages = c.fetchall()
    conn.close()
    
    return render_template('inbox.html', messages=messages)

@app.route('/decode_message/<int:message_id>', methods=['GET', 'POST'])
def decode_message_route(message_id):
    if 'user' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect(app.config['DATABASE'])
    c = conn.cursor()
    c.execute('''SELECT id, sender, message, image_path, is_read 
                 FROM messages 
                 WHERE id = ? AND receiver = ?''', 
              (message_id, session['user']))
    message = c.fetchone()
    conn.close()
    
    if not message:
        return redirect(url_for('inbox'))
    
    # Mark as read
    conn = sqlite3.connect(app.config['DATABASE'])
    c = conn.cursor()
    c.execute('''UPDATE messages SET is_read = 1 WHERE id = ?''', (message_id,))
    conn.commit()
    conn.close()
    
    decoded_message = None
    if request.method == 'POST':
        image_file = request.files['image']
        image = Image.open(image_file.stream)
        try:
            encrypted_data = decode_message(image)
            decoded_message = decrypt_message(encrypted_data.encode(), app.config['ENCRYPTION_KEY'])
        except ValueError:
            decoded_message = "No hidden message found in the image"
    
    return render_template('decode_message.html', 
                         message_id=message_id,
                         sender=message[1],
                         message=message[2],
                         image_path=message[3],
                         decoded_message=decoded_message)

@app.route('/encode', methods=['POST'])
def encode():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    image_file = request.files['image']
    message = request.form['message']
    receiver = request.form['receiver']
    
    # Validate receiver exists
    if receiver not in USER_CREDENTIALS:
        return render_template('encode.html', error="Receiver does not exist", users=USER_CREDENTIALS.keys())
    
    image = Image.open(image_file.stream)
    # Encrypt message before encoding
    encrypted_msg = encrypt_message(message, app.config['ENCRYPTION_KEY'])
    encoded_image = encode_message(image, encrypted_msg.decode())
    
    # Save the encoded image
    upload_dir = os.path.join(app.config['UPLOAD_FOLDER'], session['user'])
    os.makedirs(upload_dir, exist_ok=True)
    image_path = os.path.join(upload_dir, f"encoded_{datetime.now().strftime('%Y%m%d%H%M%S')}.png")
    encoded_image.save(image_path)
    
    # Save message to database
    conn = sqlite3.connect(app.config['DATABASE'])
    c = conn.cursor()
    c.execute('''INSERT INTO messages (sender, receiver, message, image_path)
                 VALUES (?, ?, ?, ?)''',
              (session['user'], receiver, message, image_path))
    conn.commit()
    conn.close()
    
    return send_file(image_path, mimetype='image/png', as_attachment=True, download_name='encoded_image.png')

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True)