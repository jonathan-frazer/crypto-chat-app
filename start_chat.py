#!/usr/bin/env python3
"""
Secure Local Chat - Startup Script
Launches server and client GUI windows with crypto technique display
"""

import subprocess
import sys
import os
import time
import threading
from tkinter import messagebox

def check_dependencies():
    """Check if required packages are installed"""
    try:
        import cryptography
        import Crypto
        import tkinter
        return True
    except ImportError as e:
        print(f"Missing dependency: {e}")
        print("Please install dependencies: pip install -r requirements.txt")
        return False

def launch_server_gui():
    """Launch the server GUI window"""
    try:
        subprocess.Popen([sys.executable, "server_gui.py"], 
                        creationflags=subprocess.CREATE_NEW_CONSOLE)
    except Exception as e:
        print(f"Error launching server GUI: {e}")

def launch_client_gui(client_id="client1"):
    """Launch a client GUI window with specified client ID"""
    try:
        subprocess.Popen([sys.executable, "client_gui.py", client_id], 
                        creationflags=subprocess.CREATE_NEW_CONSOLE)
    except Exception as e:
        print(f"Error launching {client_id} GUI: {e}")

def main():
    print("🔐 Secure Local Chat - Starting...")
    print("=" * 50)
    
    # Check dependencies
    if not check_dependencies():
        input("Press Enter to exit...")
        return
    
    print("✅ Dependencies check passed")
    print("🚀 Launching server and client windows...")
    
    # Launch server GUI first
    print("📡 Starting server...")
    launch_server_gui()
    
    # Wait a moment for server to start
    time.sleep(2)
    
    # Launch both client GUIs
    print("💬 Starting Client-1...")
    launch_client_gui("client1")
    
    # Wait a moment between launches
    time.sleep(1)
    
    print("💬 Starting Client-2...")
    launch_client_gui("client2")
    
    print("✅ All windows launched successfully!")
    print("\n📋 Instructions:")
    print("1. Server window will start automatically")
    print("2. Both client windows will connect to server")
    print("3. Start chatting between Client-1 and Client-2!")
    print("4. Messages are end-to-end encrypted via server relay")
    print("\n🔒 Cryptographic techniques used:")
    print("   • RSA-2048 for key exchange")
    print("   • AES-256-CBC for message encryption")
    print("   • HMAC-SHA256 for message integrity")
    print("   • PBKDF2 for password hashing")
    
    input("\nPress Enter to exit startup script (chat windows will remain open)...")

if __name__ == "__main__":
    main()

