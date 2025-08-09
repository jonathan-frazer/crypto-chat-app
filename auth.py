import json
import os
from crypto_utils import CryptoUtils


class AuthManager:
    def __init__(self, users_file="users.json"):
        self.users_file = users_file
        self.crypto_utils = CryptoUtils()
        self.users = self.load_users()
    
    def load_users(self):
        """Load users from JSON file"""
        if os.path.exists(self.users_file):
            try:
                with open(self.users_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, FileNotFoundError):
                return {}
        return {}
    
    def save_users(self):
        """Save users to JSON file"""
        with open(self.users_file, 'w') as f:
            json.dump(self.users, f, indent=2)
    
    def register_user(self, username, password):
        """Register a new user"""
        if username in self.users:
            return False, "Username already exists"
        
        # Hash the password
        password_data = self.crypto_utils.hash_password(password)
        
        # Store user data
        self.users[username] = {
            'password_hash': password_data['hash'],
            'salt': password_data['salt']
        }
        
        self.save_users()
        return True, "User registered successfully"
    
    def login_user(self, username, password):
        """Authenticate a user"""
        if username not in self.users:
            return False, "User not found"
        
        user_data = self.users[username]
        stored_hash = user_data['password_hash']
        salt = user_data['salt']
        
        if self.crypto_utils.verify_password(password, stored_hash, salt):
            return True, "Login successful"
        else:
            return False, "Invalid password"
    
    def user_exists(self, username):
        """Check if user exists"""
        return username in self.users

