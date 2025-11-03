from flask import Flask, request, jsonify, render_template
from auth import auth_bp, login_required, admin_required
from database import get_db_connection
from validators import validate_email, validate_password, sanitize_input
import logging

app = Flask(__name__)
app.secret_key = 'votre_cle_secrete_tres_securisee'
app.register_blueprint(auth_bp)

# Configuration du logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/users', methods=['GET'])
@login_required
@admin_required
def get_users():
    """Endpoint sécurisé pour récupérer les utilisateurs (admin seulement)"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Requête sécurisée avec paramètres
        cursor.execute("SELECT id, username, email, role FROM users WHERE active = ?", (1,))
        users = cursor.fetchall()
        
        conn.close()
        return jsonify([dict(user) for user in users])
    
    except Exception as e:
        logger.error(f"Erreur lors de la récupération des utilisateurs: {e}")
        return jsonify({"error": "Erreur serveur"}), 500

@app.route('/api/profile', methods=['POST'])
@login_required
def update_profile():
    """Mise à jour du profil utilisateur avec validation"""
    try:
        data = request.get_json()
        
        # Validation des entrées
        if not data:
            return jsonify({"error": "Données manquantes"}), 400
        
        email = data.get('email', '').strip()
        new_password = data.get('new_password', '').strip()
        
        # Validation email
        if email and not validate_email(email):
            return jsonify({"error": "Email invalide"}), 400
        
        # Validation mot de passe
        if new_password and not validate_password(new_password):
            return jsonify({"error": "Le mot de passe doit contenir au moins 8 caractères, une majuscule, une minuscule et un chiffre"}), 400
        
        # Sanitization des entrées
        sanitized_email = sanitize_input(email)
        
        # Mise à jour sécurisée dans la base de données
        conn = get_db_connection()
        cursor = conn.cursor()
        
        if new_password:
            from auth import hash_password
            hashed_password = hash_password(new_password)
            cursor.execute(
                "UPDATE users SET email = ?, password_hash = ? WHERE id = ?",
                (sanitized_email, hashed_password, request.user_id)
            )
        else:
            cursor.execute(
                "UPDATE users SET email = ? WHERE id = ?",
                (sanitized_email, request.user_id)
            )
        
        conn.commit()
        conn.close()
        
        return jsonify({"message": "Profil mis à jour avec succès"})
    
    except Exception as e:
        logger.error(f"Erreur mise à jour profil: {e}")
        return jsonify({"error": "Erreur serveur"}), 500

@app.route('/api/search', methods=['GET'])
@login_required
def search_users():
    """Recherche sécurisée d'utilisateurs"""
    try:
        query = request.args.get('q', '').strip()
        
        if not query:
            return jsonify({"error": "Terme de recherche requis"}), 400
        
        # Sanitization pour prévenir XSS
        sanitized_query = sanitize_input(query)
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Recherche sécurisée avec paramètres
        cursor.execute(
            "SELECT id, username, email FROM users WHERE username LIKE ? AND active = ?",
            (f"%{sanitized_query}%", 1)
        )
        
        users = cursor.fetchall()
        conn.close()
        
        return jsonify([dict(user) for user in users])
    
    except Exception as e:
        logger.error(f"Erreur recherche: {e}")
        return jsonify({"error": "Erreur serveur"}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)