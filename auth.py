from flask import Blueprint, request, jsonify, session
import sqlite3
import hashlib
import secrets
from functools import wraps
import jwt
import datetime
from database import get_db_connection

auth_bp = Blueprint('auth', __name__)

# Clé secrète pour JWT
JWT_SECRET = 'votre_cle_jwt_secrete_tres_securisee'

def hash_password(password):
    """Hash sécurisé du mot de passe"""
    salt = secrets.token_hex(16)
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000).hex() + ':' + salt

def verify_password(stored_password, provided_password):
    """Vérification du mot de passe hashé"""
    try:
        stored_hash, salt = stored_password.split(':')
        computed_hash = hashlib.pbkdf2_hmac(
            'sha256', 
            provided_password.encode(), 
            salt.encode(), 
            100000
        ).hex()
        return computed_hash == stored_hash
    except:
        return False

def generate_token(user_id, username, role):
    """Génération de token JWT"""
    payload = {
        'user_id': user_id,
        'username': username,
        'role': role,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm='HS256')

def verify_token(token):
    """Vérification du token JWT"""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def login_required(f):
    """Décorateur pour vérifier l'authentification"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = request.headers.get('Authorization')
        
        if not token or not token.startswith('Bearer '):
            return jsonify({"error": "Token d'authentification requis"}), 401
        
        token = token[7:]  # Remove 'Bearer ' prefix
        
        payload = verify_token(token)
        if not payload:
            return jsonify({"error": "Token invalide ou expiré"}), 401
        
        request.user_id = payload['user_id']
        request.username = payload['username']
        request.role = payload['role']
        
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """Décorateur pour vérifier les droits admin"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if getattr(request, 'role', None) != 'admin':
            return jsonify({"error": "Accès refusé: droits administrateur requis"}), 403
        return f(*args, **kwargs)
    return decorated_function

@auth_bp.route('/register', methods=['POST'])
def register():
    """Inscription d'un nouvel utilisateur"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({"error": "Données manquantes"}), 400
        
        username = data.get('username', '').strip()
        email = data.get('email', '').strip()
        password = data.get('password', '').strip()
        role = data.get('role', 'user')
        
        # Validation basique
        if not all([username, email, password]):
            return jsonify({"error": "Tous les champs sont requis"}), 400
        
        # Vérification de la force du mot de passe
        if len(password) < 8:
            return jsonify({"error": "Le mot de passe doit contenir au moins 8 caractères"}), 400
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Vérification si l'utilisateur existe déjà
        cursor.execute("SELECT id FROM users WHERE username = ? OR email = ?", (username, email))
        if cursor.fetchone():
            conn.close()
            return jsonify({"error": "Nom d'utilisateur ou email déjà utilisé"}), 400
        
        # Hash du mot de passe
        hashed_password = hash_password(password)
        
        # Insertion sécurisée
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            (username, email, hashed_password, role)
        )
        
        conn.commit()
        user_id = cursor.lastrowid
        conn.close()
        
        # Génération du token
        token = generate_token(user_id, username, role)
        
        return jsonify({
            "message": "Utilisateur créé avec succès",
            "token": token,
            "user": {"id": user_id, "username": username, "email": email, "role": role}
        }), 201
    
    except Exception as e:
        return jsonify({"error": f"Erreur serveur: {str(e)}"}), 500

@auth_bp.route('/login', methods=['POST'])
def login():
    """Connexion utilisateur"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({"error": "Données manquantes"}), 400
        
        username = data.get('username', '').strip()
        password = data.get('password', '').strip()
        
        if not all([username, password]):
            return jsonify({"error": "Nom d'utilisateur et mot de passe requis"}), 400
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Recherche sécurisée de l'utilisateur
        cursor.execute(
            "SELECT id, username, email, password_hash, role FROM users WHERE username = ? AND active = ?",
            (username, 1)
        )
        user = cursor.fetchone()
        conn.close()
        
        if not user or not verify_password(user['password_hash'], password):
            return jsonify({"error": "Identifiants invalides"}), 401
        
        # Génération du token
        token = generate_token(user['id'], user['username'], user['role'])
        
        return jsonify({
            "message": "Connexion réussie",
            "token": token,
            "user": {
                "id": user['id'],
                "username": user['username'],
                "email": user['email'],
                "role": user['role']
            }
        })
    
    except Exception as e:
        return jsonify({"error": f"Erreur serveur: {str(e)}"}), 500