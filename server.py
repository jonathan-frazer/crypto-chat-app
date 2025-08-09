import socket
import json
import threading
import base64
from crypto_utils import CryptoUtils
from auth import AuthManager


class SecureChatServer:
    def __init__(self, host='localhost', port=5000, enable_auth=False):
        self.host = host
        self.port = port
        self.enable_auth = enable_auth
        self.crypto_utils = CryptoUtils()
        self.auth_manager = AuthManager() if enable_auth else None
        
        # Generate RSA key pair for the server
        self.private_key, self.public_key = self.crypto_utils.generate_rsa_key_pair()
        self.public_key_pem = self.crypto_utils.serialize_public_key(self.public_key)
        
        # Store session keys and client info for each client
        self.client_sessions = {}  # address -> aes_key
        self.client_names = {}     # address -> client_name
        self.client_sockets = {}   # address -> socket
        
        # Server socket
        self.server_socket = None
        self.running = False
    
    def start(self):
        """Start the server"""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            
            self.running = True
            print(f"🔐 Secure Chat Server started on {self.host}:{self.port}")
            print(f"📋 RSA Key Size: 2048 bits")
            print(f"🔑 Authentication: {'Enabled' if self.enable_auth else 'Disabled'}")
            print("=" * 50)
            
            while self.running:
                try:
                    client_socket, address = self.server_socket.accept()
                    print(f"📡 New connection from {address}")
                    
                    # Handle client in a separate thread
                    client_thread = threading.Thread(
                        target=self.handle_client,
                        args=(client_socket, address)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                    
                except socket.error:
                    if self.running:
                        print("❌ Socket error occurred")
                    break
                    
        except Exception as e:
            print(f"❌ Server error: {e}")
        finally:
            self.stop()
    
    def stop(self):
        """Stop the server"""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        print("🛑 Server stopped")
    
    def handle_client(self, client_socket, address):
        """Handle individual client connection"""
        try:
            # Step 1: Wait for key exchange request and send public key
            print(f"🔑 Waiting for key exchange request from {address}")
            request = self.receive_json(client_socket)
            
            if request.get('type') == 'key_exchange_request':
                print(f"🔑 Sending public key to {address}")
                public_key_data = {
                    'type': 'public_key',
                    'key': base64.b64encode(self.public_key_pem).decode('utf-8')
                }
                self.send_json(client_socket, public_key_data)
                
                # Step 2: Receive encrypted AES key from client
                print(f"🔐 Receiving encrypted AES key from {address}")
                key_exchange_data = self.receive_json(client_socket)
            else:
                raise ValueError("Expected key exchange request")
            
            if key_exchange_data['type'] != 'key_exchange':
                raise ValueError("Expected key exchange data")
            
            # Decrypt the AES key
            encrypted_aes_key = base64.b64decode(key_exchange_data['encrypted_key'])
            aes_key = self.crypto_utils.decrypt_with_rsa(encrypted_aes_key, self.private_key)
            
            # Get client name
            client_name = key_exchange_data.get('client_name', f"Client-{address[1]}")
            
            # Store the session key, client name, and socket
            self.client_sessions[address] = aes_key
            self.client_names[address] = client_name
            self.client_sockets[address] = client_socket
            print(f"✅ Key exchange completed with {client_name} ({address})")
            
            # Step 3: Handle authentication if enabled
            if self.enable_auth:
                auth_result = self.handle_authentication(client_socket, address)
                if not auth_result:
                    print(f"❌ Authentication failed for {address}")
                    return
            
            # Step 4: Handle encrypted messages
            print(f"💬 Starting encrypted chat with {address}")
            self.handle_encrypted_messages(client_socket, address)
            
        except Exception as e:
            print(f"❌ Error handling client {address}: {e}")
        finally:
            # Clean up client data
            client_name = self.client_names.get(address, str(address))
            if address in self.client_sessions:
                del self.client_sessions[address]
            if address in self.client_names:
                del self.client_names[address]
            if address in self.client_sockets:
                del self.client_sockets[address]
            client_socket.close()
            print(f"🔌 Connection closed with {client_name} ({address})")
    
    def handle_authentication(self, client_socket, address):
        """Handle user authentication"""
        try:
            # Receive login credentials
            auth_data = self.receive_json(client_socket)
            
            if auth_data['type'] == 'login':
                username = auth_data['username']
                password = auth_data['password']
                
                success, message = self.auth_manager.login_user(username, password)
                
                response = {
                    'type': 'auth_response',
                    'success': success,
                    'message': message
                }
                
                self.send_json(client_socket, response)
                return success
                
            elif auth_data['type'] == 'register':
                username = auth_data['username']
                password = auth_data['password']
                
                success, message = self.auth_manager.register_user(username, password)
                
                response = {
                    'type': 'auth_response',
                    'success': success,
                    'message': message
                }
                
                self.send_json(client_socket, response)
                return success
                
        except Exception as e:
            print(f"❌ Authentication error: {e}")
            return False
    
    def handle_encrypted_messages(self, client_socket, address):
        """Handle encrypted message exchange and relay between clients"""
        while self.running:
            try:
                # Receive encrypted message
                encrypted_data = self.receive_json(client_socket)
                
                if encrypted_data['type'] == 'message':
                    # Display the exact encrypted message received
                    sender_name = self.client_names.get(address, str(address))
                    sender_aes_key = self.client_sessions[address]
                    
                    print(f"📨 Encrypted message received from {sender_name}:")
                    print(f"   Raw data: {encrypted_data['data']}")
                    print(f"🔐 {sender_name} -> AES-256 decryption -> Processing...")
                    print(f"🔄 Relaying encrypted message to other clients...")
                    
                    # Decrypt message to get original content
                    decrypted_message = self.crypto_utils.decrypt_with_aes(
                        encrypted_data['data'], sender_aes_key
                    )
                    message_text = decrypted_message.decode('utf-8')
                    
                    # Relay the message to all other connected clients
                    relayed_count = 0
                    for client_addr, client_socket_ref in self.client_sockets.items():
                        if client_addr != address:  # Don't send back to sender
                            try:
                                # Re-encrypt the message with the recipient's AES key
                                recipient_aes_key = self.client_sessions[client_addr]
                                encrypted_for_recipient = self.crypto_utils.encrypt_with_aes(
                                    message_text.encode('utf-8'), recipient_aes_key
                                )
                                
                                # Send the message to the recipient
                                relay_data = {
                                    'type': 'client_message',
                                    'sender': sender_name,
                                    'data': encrypted_for_recipient
                                }
                                
                                self.send_json(client_socket_ref, relay_data)
                                relayed_count += 1
                                
                                recipient_name = self.client_names.get(client_addr, str(client_addr))
                                print(f"✅ Message relayed to {recipient_name} (AES-256 encrypted)")
                                print(f"   Encrypted for {recipient_name}: {encrypted_for_recipient}")
                                
                            except Exception as relay_error:
                                recipient_name = self.client_names.get(client_addr, str(client_addr))
                                print(f"❌ Failed to relay message to {recipient_name}: {relay_error}")
                    
                    # Send acknowledgment to sender
                    ack_msg = f"Message delivered to {relayed_count} client(s)"
                    ack = {'type': 'ack', 'message': ack_msg}
                    self.send_json(client_socket, ack)
                    
                    print(f"📊 Cryptographic operations: RSA key exchange, AES-256-CBC encryption/decryption, HMAC-SHA256 integrity")
                    
                elif encrypted_data['type'] == 'disconnect':
                    client_name = self.client_names.get(address, str(address))
                    print(f"👋 {client_name} requested disconnect")
                    break
                    
            except Exception as e:
                client_name = self.client_names.get(address, str(address))
                print(f"❌ Error processing message from {client_name}: {e}")
                break
    
    def send_json(self, client_socket, data):
        """Send JSON data to client"""
        message = json.dumps(data).encode('utf-8')
        length = len(message)
        header = length.to_bytes(4, byteorder='big')
        client_socket.send(header + message)
    
    def receive_json(self, client_socket):
        """Receive JSON data from client"""
        # Receive message length
        header = client_socket.recv(4)
        if not header:
            raise ConnectionError("Connection closed by client")
        
        length = int.from_bytes(header, byteorder='big')
        
        # Receive message data
        data = b''
        while len(data) < length:
            chunk = client_socket.recv(length - len(data))
            if not chunk:
                raise ConnectionError("Connection closed by client")
            data += chunk
        
        return json.loads(data.decode('utf-8'))


def main():
    """Main function to run the server"""
    print("🔐 Secure Local Chat Server")
    print("=" * 30)
    
    # Ask user if they want to enable authentication
    enable_auth = input("Enable authentication? (y/n): ").lower().strip() == 'y'
    
    # Create and start server
    server = SecureChatServer(enable_auth=enable_auth)
    
    try:
        server.start()
    except KeyboardInterrupt:
        print("\n🛑 Shutting down server...")
        server.stop()


if __name__ == "__main__":
    main()
