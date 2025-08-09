import socket
import json
import threading
import base64
import time
from crypto_utils import CryptoUtils


class SecureChatClient:
    def __init__(self, host='localhost', port=5000, client_name=None):
        self.host = host
        self.port = port
        self.crypto_utils = CryptoUtils()
        
        # Client socket
        self.client_socket = None
        self.connected = False
        
        # Session data
        self.server_public_key = None
        self.aes_key = None
        self.username = None
        self.client_name = client_name or "Unknown"
        
        # Message receiving thread
        self.receive_thread = None
        self.running = False
        
        # Message callback for GUI
        self.message_callback = None
    
    def connect(self):
        """Connect to the server"""
        try:
            self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client_socket.connect((self.host, self.port))
            self.connected = True
            
            print(f"🔗 Connected to server at {self.host}:{self.port}")
            
            # Set running flag (key exchange will be done separately)
            self.running = True
            
            return True
            
        except Exception as e:
            print(f"❌ Connection failed: {e}")
            return False
    
    def perform_key_exchange(self):
        """Perform RSA key exchange with server"""
        try:
            # Step 1: Request key exchange
            print("🔑 Requesting key exchange...")
            request = {'type': 'key_exchange_request'}
            self.send_json(request)
            
            # Step 2: Receive server's public key
            print("🔑 Receiving server's public key...")
            public_key_data = self.receive_json()
            
            if public_key_data['type'] != 'public_key':
                raise ValueError("Expected public key data")
            
            # Deserialize the public key
            public_key_pem = base64.b64decode(public_key_data['key'])
            self.server_public_key = self.crypto_utils.deserialize_public_key(public_key_pem)
            print("✅ Received server's public key")
            
            # Step 3: Generate AES key and encrypt it with server's public key
            print("🔐 Generating AES session key...")
            self.aes_key = self.crypto_utils.generate_aes_key()
            
            encrypted_aes_key = self.crypto_utils.encrypt_with_rsa(self.aes_key, self.server_public_key)
            
            # Send encrypted AES key to server
            key_exchange_data = {
                'type': 'key_exchange',
                'encrypted_key': base64.b64encode(encrypted_aes_key).decode('utf-8'),
                'client_name': self.client_name
            }
            
            self.send_json(key_exchange_data)
            print("✅ Key exchange completed")
            
        except Exception as e:
            print(f"❌ Key exchange failed: {e}")
            raise
    
    def authenticate(self):
        """Handle user authentication"""
        try:
            print("\n🔐 Authentication Required")
            print("1. Login")
            print("2. Register")
            
            choice = input("Choose option (1/2): ").strip()
            
            if choice == "1":
                return self.login()
            elif choice == "2":
                return self.register()
            else:
                print("❌ Invalid choice")
                return False
                
        except Exception as e:
            print(f"❌ Authentication error: {e}")
            return False
    
    def login(self):
        """Login with existing credentials"""
        username = input("Username: ").strip()
        password = input("Password: ").strip()
        
        auth_data = {
            'type': 'login',
            'username': username,
            'password': password
        }
        
        self.send_json(auth_data)
        response = self.receive_json()
        
        if response['success']:
            self.username = username
            print(f"✅ {response['message']}")
            return True
        else:
            print(f"❌ {response['message']}")
            return False
    
    def register(self):
        """Register new user"""
        username = input("Username: ").strip()
        password = input("Password: ").strip()
        confirm_password = input("Confirm Password: ").strip()
        
        if password != confirm_password:
            print("❌ Passwords do not match")
            return False
        
        auth_data = {
            'type': 'register',
            'username': username,
            'password': password
        }
        
        self.send_json(auth_data)
        response = self.receive_json()
        
        if response['success']:
            self.username = username
            print(f"✅ {response['message']}")
            return True
        else:
            print(f"❌ {response['message']}")
            return False
    
    def send_message(self, message):
        """Send encrypted message to server"""
        if not self.connected or not self.aes_key:
            print("❌ Not connected or key exchange not completed")
            return False
        
        try:
            # Encrypt the message
            encrypted_data = self.crypto_utils.encrypt_with_aes(
                message.encode('utf-8'), self.aes_key
            )
            
            # Send encrypted message
            message_data = {
                'type': 'message',
                'data': encrypted_data
            }
            
            self.send_json(message_data)
            return True
            
        except Exception as e:
            print(f"❌ Failed to send message: {e}")
            return False
    
    def set_message_callback(self, callback):
        """Set callback function for received messages"""
        self.message_callback = callback
    
    def receive_messages(self):
        """Receive and process messages from server"""
        while self.running and self.connected:
            try:
                data = self.receive_json()
                
                if data['type'] == 'ack':
                    print(f"✅ {data['message']}")
                    
                elif data['type'] == 'client_message':
                    # For GUI clients, the GUI handles this directly
                    # For console clients, handle here
                    if self.message_callback:
                        # Let GUI handle the decryption and display
                        pass
                    else:
                        # Console client - decrypt and display
                        encrypted_data = data['data']
                        sender = data['sender']
                        
                        # Decrypt the message
                        decrypted_message = self.crypto_utils.decrypt_with_aes(
                            encrypted_data, self.aes_key
                        )
                        message_text = decrypted_message.decode('utf-8')
                        print(f"📨 {sender}: {message_text}")
                    
                elif data['type'] == 'auth_response':
                    # This should be handled in the authentication flow
                    pass
                    
            except Exception as e:
                if self.running:
                    print(f"❌ Error receiving message: {e}")
                break
    
    def disconnect(self):
        """Disconnect from server"""
        try:
            if self.connected:
                # Send disconnect message
                disconnect_data = {'type': 'disconnect'}
                self.send_json(disconnect_data)
                
                self.running = False
                self.connected = False
                
                if self.client_socket:
                    self.client_socket.close()
                
                print("🔌 Disconnected from server")
                
        except Exception as e:
            print(f"❌ Error during disconnect: {e}")
    
    def send_json(self, data):
        """Send JSON data to server"""
        message = json.dumps(data).encode('utf-8')
        length = len(message)
        header = length.to_bytes(4, byteorder='big')
        self.client_socket.send(header + message)
    
    def receive_json(self):
        """Receive JSON data from server"""
        # Receive message length
        header = self.client_socket.recv(4)
        if not header:
            raise ConnectionError("Connection closed by server")
        
        length = int.from_bytes(header, byteorder='big')
        
        # Receive message data
        data = b''
        while len(data) < length:
            chunk = self.client_socket.recv(length - len(data))
            if not chunk:
                raise ConnectionError("Connection closed by server")
            data += chunk
        
        return json.loads(data.decode('utf-8'))
    
    def chat_loop(self):
        """Main chat loop"""
        print("\n💬 Secure Chat Started!")
        print("Type 'quit' to exit")
        print("=" * 30)
        
        while self.connected and self.running:
            try:
                message = input(f"[{self.username or 'You'}]: ").strip()
                
                if message.lower() == 'quit':
                    break
                
                if message:
                    if self.send_message(message):
                        print(f"📤 Message sent: {message}")
                    else:
                        print("❌ Failed to send message")
                        
            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"❌ Error: {e}")
                break
        
        self.disconnect()


def main():
    """Main function to run the client"""
    print("🔐 Secure Local Chat Client")
    print("=" * 30)
    
    # Get server details
    host = input("Server host (default: localhost): ").strip() or 'localhost'
    port = input("Server port (default: 5000): ").strip() or '5000'
    
    try:
        port = int(port)
    except ValueError:
        print("❌ Invalid port number")
        return
    
    # Create and connect client
    client = SecureChatClient(host, port)
    
    if client.connect():
        try:
            # Check if authentication is needed (this will be determined by server response)
            # For now, we'll assume it might be needed
            auth_needed = input("Does the server require authentication? (y/n): ").lower().strip() == 'y'
            
            if auth_needed:
                if not client.authenticate():
                    print("❌ Authentication failed")
                    return
            
            # Start chat
            client.chat_loop()
            
        except KeyboardInterrupt:
            print("\n🛑 Shutting down client...")
            client.disconnect()


if __name__ == "__main__":
    main()
