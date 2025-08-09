#!/usr/bin/env python3
"""
Secure Local Chat - Client GUI
Multi-client interface with crypto technique display and end-to-end encryption
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import queue
import json
import base64
import time
import sys
import os
from client import SecureChatClient
from crypto_utils import CryptoUtils

class ClientGUI:
    def __init__(self, root, client_name=None, window_pos=None):
        self.root = root
        self.client_name = client_name or "Client-Unknown"
        self.root.title(f"💬 {self.client_name}")
        self.root.geometry("700x600")
        self.root.resizable(True, True)
        
        # Position window if specified
        if window_pos:
            self.root.geometry(f"700x600+{window_pos[0]}+{window_pos[1]}")
        
        # Chat client
        self.client = None
        self.connected = False
        
        # Message queue for thread-safe GUI updates
        self.message_queue = queue.Queue()
        
        # Setup GUI
        self.setup_gui()
        
        # Start message processing
        self.process_messages()
        
        # Auto-connect to server
        self.auto_connect()
    
    def setup_gui(self):
        """Setup the GUI components"""
        # Main frame
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(2, weight=1)
        
        # Title and status
        title_frame = ttk.Frame(main_frame)
        title_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        
        title_label = ttk.Label(title_frame, text=f"💬 {self.client_name}", 
                               font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, sticky=tk.W)
        
        self.status_var = tk.StringVar(value="Connecting to server...")
        self.status_label = ttk.Label(title_frame, textvariable=self.status_var, 
                                     foreground="orange", font=("Arial", 10))
        self.status_label.grid(row=1, column=0, sticky=tk.W, pady=(5, 0))
        
        # Crypto info frame
        crypto_frame = ttk.LabelFrame(main_frame, text="🔒 Cryptographic Techniques", padding="5")
        crypto_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        
        crypto_info = """
🔐 RSA-2048: Key exchange with server
🔑 AES-256-CBC: Message encryption (symmetric)
🛡️ HMAC-SHA256: Message integrity verification
🔒 End-to-end encryption: Messages encrypted before transmission
        """
        
        crypto_text = tk.Text(crypto_frame, height=6, wrap=tk.WORD, 
                             font=("Consolas", 9), bg="#f0f0f0")
        crypto_text.insert(tk.END, crypto_info)
        crypto_text.config(state=tk.DISABLED)
        crypto_text.grid(row=0, column=0, sticky=(tk.W, tk.E))
        
        # Chat area
        chat_frame = ttk.LabelFrame(main_frame, text="💬 Chat", padding="5")
        chat_frame.grid(row=2, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        chat_frame.columnconfigure(0, weight=1)
        chat_frame.rowconfigure(0, weight=1)
        
        # Chat display
        self.chat_display = scrolledtext.ScrolledText(
            chat_frame, 
            wrap=tk.WORD, 
            height=15,
            state=tk.DISABLED,
            font=("Consolas", 9)
        )
        self.chat_display.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure text tags for colored messages
        self.chat_display.tag_configure("sent", foreground="blue")
        self.chat_display.tag_configure("received", foreground="green")
        self.chat_display.tag_configure("system", foreground="gray")
        
        # Message input frame
        msg_frame = ttk.Frame(main_frame)
        msg_frame.grid(row=3, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        msg_frame.columnconfigure(0, weight=1)
        
        # Message input
        self.message_var = tk.StringVar()
        self.message_entry = ttk.Entry(msg_frame, textvariable=self.message_var, 
                                      font=("Arial", 10))
        self.message_entry.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 5))
        self.message_entry.bind("<Return>", self.send_message)
        
        # Send button
        self.send_btn = ttk.Button(msg_frame, text="Send", command=self.send_message, 
                                  state="disabled")
        self.send_btn.grid(row=0, column=1)
        
        # Control frame (only clear button)
        control_frame = ttk.Frame(main_frame)
        control_frame.grid(row=4, column=0, sticky=(tk.W, tk.E))
        
        # Clear chat button
        clear_btn = ttk.Button(control_frame, text="Clear Chat", command=self.clear_chat)
        clear_btn.grid(row=0, column=0)
    
    def auto_connect(self):
        """Automatically connect to server"""
        def auto_connect():
            time.sleep(1)  # Wait for server to start
            self.connect_to_server()
        
        threading.Thread(target=auto_connect, daemon=True).start()
    
    def connect_to_server(self):
        """Connect to the server"""
        if self.connected:
            return
        
        def connect_thread():
            try:
                self.client = SecureChatClient(host='localhost', port=5000, client_name=self.client_name)
                self.client.connect()
                
                # Set message callback for receiving messages from other clients
                self.client.set_message_callback(self.on_message_received)
                
                # Perform key exchange - show details in console
                print("🔐 Performing RSA key exchange...")
                self.client.perform_key_exchange()
                print("✅ RSA-2048 key exchange completed")
                print("🔑 AES-256 key established for encryption")
                
                self.connected = True
                self.log_message("✅ Connected to server successfully!", "success")
                print("💬 Ready to send encrypted messages")
                
                # Update GUI
                self.message_queue.put(("update_status", "Connected", "green"))
                self.message_queue.put(("update_buttons", "connected"))
                
                # Start receiving messages
                self.receive_messages()
                
            except Exception as e:
                self.log_message(f"❌ Connection failed: {e}", "error")
                self.message_queue.put(("update_status", "Connection failed", "red"))
                self.message_queue.put(("update_buttons", "disconnected"))
        
        threading.Thread(target=connect_thread, daemon=True).start()
    
    def disconnect_from_server(self):
        """Disconnect from server"""
        if not self.connected or not self.client:
            return
        
        def disconnect_thread():
            try:
                self.client.disconnect()
                self.connected = False
                print("🛑 Disconnected from server")
                
                # Update GUI
                self.message_queue.put(("update_status", "Disconnected", "orange"))
                self.message_queue.put(("update_buttons", "disconnected"))
                
            except Exception as e:
                self.log_message(f"❌ Error disconnecting: {e}", "error")
        
        threading.Thread(target=disconnect_thread, daemon=True).start()
    
    def send_message(self, event=None):
        """Send a message"""
        if not self.connected or not self.client:
            return
        
        message = self.message_var.get().strip()
        if not message:
            return
        
        def send_thread():
            try:
                # Show crypto details in console, not GUI
                print(f"🔐 Encrypting message: '{message}'")
                
                # Store the message to display after acknowledgment
                self._last_sent_message = message
                
                self.client.send_message(message)
                print(f"✅ Message sent (AES-256 encrypted)")
                
                # Clear input
                self.message_queue.put(("clear_input",))
                
            except Exception as e:
                self.log_message(f"❌ Error sending message: {e}", "error")
                # Remove stored message if sending failed
                if hasattr(self, '_last_sent_message'):
                    delattr(self, '_last_sent_message')
        
        threading.Thread(target=send_thread, daemon=True).start()
    
    def receive_messages(self):
        """Receive messages from server"""
        def receive_thread():
            try:
                while self.connected and self.client:
                    try:
                        # Use the client's receive_json method to get server responses
                        data = self.client.receive_json()
                        
                        if data['type'] == 'ack':
                            # Server acknowledged our message - show crypto details in console
                            print(f"✅ {data['message']}")
                            
                            # If this is confirmation of our sent message, display it in chat
                            if hasattr(self, '_last_sent_message'):
                                self.log_message(f"📨 {self.client_name}: {self._last_sent_message}", "sent")
                                delattr(self, '_last_sent_message')
                        elif data['type'] == 'client_message':
                            # Message from another client - decrypt and display
                            try:
                                sender = data['sender']
                                encrypted_data = data['data']
                                
                                # Show decryption details in console
                                print(f"🔐 Decrypting message from {sender}...")
                                
                                # Decrypt the message using our AES key
                                decrypted_message = self.client.crypto_utils.decrypt_with_aes(
                                    encrypted_data, self.client.aes_key
                                )
                                message_text = decrypted_message.decode('utf-8')
                                
                                print(f"✅ Message decrypted (AES-256)")
                                
                                # Display the decrypted message cleanly in GUI
                                self.log_message(f"📨 {sender}: {message_text}", "received")
                                
                            except Exception as decrypt_error:
                                self.log_message(f"❌ Error decrypting message: {decrypt_error}", "error")
                        elif data['type'] == 'auth_response':
                            # Authentication response (if needed)
                            pass
                        else:
                            # Unknown message type
                            self.log_message(f"❓ Unknown server message type: {data['type']}", "warning")
                            
                    except Exception as e:
                        if self.connected:
                            self.log_message(f"❌ Error receiving messages: {e}", "error")
                        break
            except Exception as e:
                if self.connected:
                    self.log_message(f"❌ Error in receive thread: {e}", "error")
        
        threading.Thread(target=receive_thread, daemon=True).start()
    
    def on_message_received(self, sender, message):
        """Callback for messages received from other clients"""
        self.log_message(f"📨 {sender}: {message}", "message")
    
    def log_message(self, message, msg_type="info"):
        """Add message to chat with timestamp and type"""
        import datetime
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        
        formatted_msg = f"[{timestamp}] {message}\n"
        
        # Use text tags for message coloring
        if msg_type in ["sent", "received"]:
            self.message_queue.put(("log_colored", formatted_msg, msg_type))
        else:
            # System messages (info, success, error, warning)
            self.message_queue.put(("log_colored", formatted_msg, "system"))
    
    def clear_chat(self):
        """Clear the chat display"""
        self.chat_display.config(state=tk.NORMAL)
        self.chat_display.delete(1.0, tk.END)
        self.chat_display.config(state=tk.DISABLED)
    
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
                    self.chat_display.config(state=tk.NORMAL)
                    self.chat_display.insert(tk.END, message)
                    self.chat_display.see(tk.END)
                    self.chat_display.config(state=tk.DISABLED)
                
                elif msg_type == "log_colored":
                    message, tag = data, args[0]
                    self.chat_display.config(state=tk.NORMAL)
                    start_pos = self.chat_display.index(tk.END + "-1c")
                    self.chat_display.insert(tk.END, message)
                    end_pos = self.chat_display.index(tk.END + "-1c")
                    self.chat_display.tag_add(tag, start_pos, end_pos)
                    self.chat_display.see(tk.END)
                    self.chat_display.config(state=tk.DISABLED)
                
                elif msg_type == "update_status":
                    status, color = data, args[0]
                    self.status_var.set(status)
                    self.status_label.config(foreground=color)
                
                elif msg_type == "update_buttons":
                    state = data
                    if state == "connected":
                        self.send_btn.config(state="normal")
                        self.message_entry.config(state="normal")
                    elif state == "disconnected":
                        self.send_btn.config(state="disabled")
                        self.message_entry.config(state="disabled")
                
                elif msg_type == "clear_input":
                    self.message_var.set("")
                
        except queue.Empty:
            pass
        
        # Schedule next check
        self.root.after(100, self.process_messages)

def load_config():
    """Load configuration from config.json"""
    try:
        with open('config.json', 'r') as f:
            return json.load(f)
    except:
        return {
            "clients": {
                "client1": {"name": "Client-1", "window_position": {"x": 50, "y": 50}},
                "client2": {"name": "Client-2", "window_position": {"x": 770, "y": 50}}
            }
        }

def main():
    config = load_config()
    
    # Determine which client this is based on command line arguments
    client_id = "client1"
    if len(sys.argv) > 1:
        client_id = sys.argv[1]
    
    # Get client configuration
    client_config = config["clients"].get(client_id, config["clients"]["client1"])
    client_name = client_config["name"]
    
    # Calculate window position
    window_pos_config = client_config.get("window_position", {"x": 50, "y": 50})
    window_pos = (window_pos_config["x"], window_pos_config["y"])
    
    root = tk.Tk()
    app = ClientGUI(root, client_name=client_name, window_pos=window_pos)
    
    # Handle window close
    def on_closing():
        if app.connected and app.client:
            app.disconnect_from_server()
        root.destroy()
    
    root.protocol("WM_DELETE_WINDOW", on_closing)
    root.mainloop()

if __name__ == "__main__":
    main()
