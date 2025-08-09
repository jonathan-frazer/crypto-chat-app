#!/usr/bin/env python3
"""
Secure Local Chat - Server GUI
Simplified server interface with crypto technique display
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import queue
import json
import base64
import socket
import time
from server import SecureChatServer
from crypto_utils import CryptoUtils

class GUIServer(SecureChatServer):
    """Extended server class with GUI logging"""
    
    def __init__(self, host='localhost', port=5000, enable_auth=False, gui_queue=None):
        super().__init__(host, port, enable_auth)
        self.gui_queue = gui_queue
    
    def log_to_gui(self, message, msg_type="info"):
        """Send log message to GUI with proper formatting"""
        if self.gui_queue:
            import datetime
            timestamp = datetime.datetime.now().strftime("%H:%M:%S")
            formatted_msg = f"[{timestamp}] {message}\n"
            self.gui_queue.put(("log", formatted_msg, msg_type))
    
    def handle_client(self, client_socket, address):
        """Override to add GUI logging"""
        self.log_to_gui(f"🔗 New client connected: {address}", "success")
        try:
            # Step 1: Wait for key exchange request and send public key
            self.log_to_gui(f"🔑 Waiting for key exchange request from {address}", "info")
            request = self.receive_json(client_socket)
            
            if request.get('type') == 'key_exchange_request':
                self.log_to_gui(f"🔑 Sending public key to {address}", "info")
                public_key_data = {
                    'type': 'public_key',
                    'key': base64.b64encode(self.public_key_pem).decode('utf-8')
                }
                self.send_json(client_socket, public_key_data)
                
                # Step 2: Receive encrypted AES key from client
                self.log_to_gui(f"🔐 Receiving encrypted AES key from {address}", "info")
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
            self.log_to_gui(f"✅ Key exchange completed with {client_name} ({address})", "success")
            
            # Step 3: Handle authentication if enabled
            if self.enable_auth:
                auth_result = self.handle_authentication(client_socket, address)
                if not auth_result:
                    self.log_to_gui(f"❌ Authentication failed for {address}", "error")
                    return
            
            # Step 4: Handle encrypted messages
            self.log_to_gui(f"💬 Starting encrypted chat with {client_name}", "info")
            self.handle_encrypted_messages(client_socket, address)
            
        except Exception as e:
            self.log_to_gui(f"❌ Error handling client {address}: {e}", "error")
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
            self.log_to_gui(f"🔌 Connection closed with {client_name} ({address})", "info")
    
    def handle_encrypted_messages(self, client_socket, address):
        """Override to add GUI logging for messages (crypto techniques only, not content)"""
        while self.running:
            try:
                # Receive encrypted message
                encrypted_data = self.receive_json(client_socket)
                
                if encrypted_data['type'] == 'message':
                    # Get sender info
                    sender_name = self.client_names.get(address, str(address))
                    sender_aes_key = self.client_sessions[address]
                    
                    # Display the exact encrypted message received
                    self.log_to_gui(f"📨 Encrypted message received from {sender_name}:", "info")
                    self.log_to_gui(f"   Raw data: {encrypted_data['data']}", "info")
                    self.log_to_gui(f"🔐 {sender_name} -> AES-256 decryption -> Processing...", "info")
                    self.log_to_gui(f"🔄 Relaying encrypted message to other clients...", "info")
                    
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
                                self.log_to_gui(f"✅ Message relayed to {recipient_name} (AES-256 encrypted)", "success")
                                self.log_to_gui(f"   Encrypted for {recipient_name}: {encrypted_for_recipient}", "info")
                                
                            except Exception as relay_error:
                                recipient_name = self.client_names.get(client_addr, str(client_addr))
                                self.log_to_gui(f"❌ Failed to relay message to {recipient_name}: {relay_error}", "error")
                    
                    # Send acknowledgment to sender
                    ack_msg = f"Message delivered to {relayed_count} client(s)"
                    ack = {'type': 'ack', 'message': ack_msg}
                    self.send_json(client_socket, ack)
                    
                    self.log_to_gui(f"📊 Cryptographic operations: RSA key exchange, AES-256-CBC encryption/decryption, HMAC-SHA256 integrity", "info")
                    
                elif encrypted_data['type'] == 'disconnect':
                    client_name = self.client_names.get(address, str(address))
                    self.log_to_gui(f"👋 {client_name} requested disconnect", "info")
                    break
                    
            except Exception as e:
                client_name = self.client_names.get(address, str(address))
                self.log_to_gui(f"❌ Error processing message from {client_name}: {e}", "error")
                break

class ServerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Secure Chat Server")
        self.root.geometry("700x600")
        self.root.resizable(True, True)
        
        # Server instance
        self.server = None
        self.running = False
        
        # Message queue for thread-safe GUI updates
        self.message_queue = queue.Queue()
        
        # Setup GUI
        self.setup_gui()
        
        # Start message processing
        self.process_messages()
        
        # Auto-start server
        self.auto_start_server()
    
    def setup_gui(self):
        """Setup the GUI components"""
        # Main frame
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(1, weight=1)
        
        # Title and status
        title_frame = ttk.Frame(main_frame)
        title_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        
        title_label = ttk.Label(title_frame, text="🔐 Secure Chat Server", 
                               font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, sticky=tk.W)
        
        self.status_var = tk.StringVar(value="Starting server...")
        self.status_label = ttk.Label(title_frame, textvariable=self.status_var, 
                                     foreground="orange", font=("Arial", 10))
        self.status_label.grid(row=1, column=0, sticky=tk.W, pady=(5, 0))
        
        # Crypto info frame
        crypto_frame = ttk.LabelFrame(main_frame, text="🔒 Cryptographic Techniques", padding="5")
        crypto_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        
        crypto_info = """
🔐 RSA-2048: Key exchange and digital signatures
🔑 AES-256-CBC: Message encryption with HMAC integrity
🛡️ HMAC-SHA256: Message authentication and tamper detection
🔒 PBKDF2: Password hashing with salt (if authentication enabled)
        """
        
        crypto_text = tk.Text(crypto_frame, height=6, wrap=tk.WORD, 
                             font=("Consolas", 9), bg="#f0f0f0")
        crypto_text.insert(tk.END, crypto_info)
        crypto_text.config(state=tk.DISABLED)
        crypto_text.grid(row=0, column=0, sticky=(tk.W, tk.E))
        
        # Server control frame
        control_frame = ttk.Frame(main_frame)
        control_frame.grid(row=2, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        
        self.start_btn = ttk.Button(control_frame, text="Start Server", 
                                   command=self.start_server, state="disabled")
        self.start_btn.grid(row=0, column=0, padx=(0, 5))
        
        self.stop_btn = ttk.Button(control_frame, text="Stop Server", 
                                  command=self.stop_server, state="disabled")
        self.stop_btn.grid(row=0, column=1)
        
        # Log area
        log_frame = ttk.LabelFrame(main_frame, text="📋 Server Log", padding="5")
        log_frame.grid(row=3, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        
        self.log_display = scrolledtext.ScrolledText(
            log_frame, 
            wrap=tk.WORD, 
            height=15,
            state=tk.DISABLED,
            font=("Consolas", 9)
        )
        self.log_display.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Clear log button
        clear_btn = ttk.Button(log_frame, text="Clear Log", command=self.clear_log)
        clear_btn.grid(row=1, column=0, pady=(5, 0))
    
    def auto_start_server(self):
        """Automatically start the server"""
        def auto_start():
            self.start_server()
        
        threading.Thread(target=auto_start, daemon=True).start()
    
    def start_server(self):
        """Start the server"""
        if self.running:
            return
        
        def start_thread():
            try:
                self.server = GUIServer(host='localhost', port=5000, enable_auth=False, gui_queue=self.message_queue)
                self.server.start()
                self.running = True
                self.log_message("✅ Server started successfully on localhost:5000", "success")
                self.log_message("🔐 RSA-2048 key pair generated", "info")
                self.log_message("🔄 Ready for client connections", "info")
                
                # Update GUI
                self.message_queue.put(("update_status", "Server running", "green"))
                self.message_queue.put(("update_buttons", "running"))
                
            except Exception as e:
                self.log_message(f"❌ Error starting server: {e}", "error")
                self.message_queue.put(("update_status", "Server failed to start", "red"))
        
        threading.Thread(target=start_thread, daemon=True).start()
    

    
    def stop_server(self):
        """Stop the server"""
        if not self.running or not self.server:
            return
        
        def stop_thread():
            try:
                self.server.stop()
                self.running = False
                self.log_message("🛑 Server stopped", "info")
                
                # Update GUI
                self.message_queue.put(("update_status", "Server stopped", "orange"))
                self.message_queue.put(("update_buttons", "stopped"))
                
            except Exception as e:
                self.log_message(f"❌ Error stopping server: {e}", "error")
        
        threading.Thread(target=stop_thread, daemon=True).start()
    
    def log_message(self, message, msg_type="info"):
        """Add message to log with timestamp and type"""
        import datetime
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        
        # Color coding
        colors = {
            "info": "blue",
            "success": "green", 
            "error": "red",
            "warning": "orange"
        }
        
        color = colors.get(msg_type, "black")
        formatted_msg = f"[{timestamp}] {message}\n"
        
        self.message_queue.put(("log", formatted_msg, color))
    
    def clear_log(self):
        """Clear the log display"""
        self.log_display.config(state=tk.NORMAL)
        self.log_display.delete(1.0, tk.END)
        self.log_display.config(state=tk.DISABLED)
    
    def process_messages(self):
        """Process messages from queue"""
        try:
            while True:
                queue_item = self.message_queue.get_nowait()
                
                # Handle different queue item formats
                if len(queue_item) == 1:
                    msg_type = queue_item[0]
                    data = None
                    args = []
                else:
                    msg_type, data, *args = queue_item
                
                if msg_type == "log":
                    message, color = data, args[0]
                    self.log_display.config(state=tk.NORMAL)
                    self.log_display.insert(tk.END, message)
                    self.log_display.see(tk.END)
                    self.log_display.config(state=tk.DISABLED)
                
                elif msg_type == "update_status":
                    status, color = data, args[0]
                    self.status_var.set(status)
                    self.status_label.config(foreground=color)
                
                elif msg_type == "update_buttons":
                    state = data
                    if state == "running":
                        self.start_btn.config(state="disabled")
                        self.stop_btn.config(state="normal")
                    elif state == "stopped":
                        self.start_btn.config(state="normal")
                        self.stop_btn.config(state="disabled")
                
        except queue.Empty:
            pass
        
        # Schedule next check
        self.root.after(100, self.process_messages)

def main():
    root = tk.Tk()
    app = ServerGUI(root)
    
    # Handle window close
    def on_closing():
        if app.running and app.server:
            app.stop_server()
        root.destroy()
    
    root.protocol("WM_DELETE_WINDOW", on_closing)
    root.mainloop()

if __name__ == "__main__":
    main()
