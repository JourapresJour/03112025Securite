import re
import html

def validate_email(email):
    """Validation d'email sécurisée"""
    if not email or not isinstance(email, str):
        return False
    
    email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(email_pattern, email))

def validate_password(password):
    """Validation de la force du mot de passe"""
    if not password or not isinstance(password, str):
        return False
    
    # Au moins 8 caractères, une majuscule, une minuscule, un chiffre
    if len(password) < 8:
        return False
    
    if not re.search(r'[A-Z]', password):
        return False
    
    if not re.search(r'[a-z]', password):
        return False
    
    if not re.search(r'\d', password):
        return False
    
    return True

def validate_username(username):
    """Validation du nom d'utilisateur"""
    if not username or not isinstance(username, str):
        return False
    
    # Alphanumérique et underscore, 3-20 caractères
    username_pattern = r'^[a-zA-Z0-9_]{3,20}$'
    return bool(re.match(username_pattern, username))

def sanitize_input(input_string):
    """Sanitization des entrées utilisateur pour prévenir XSS"""
    if not input_string or not isinstance(input_string, str):
        return ""
    
    # Échappement des caractères HTML
    sanitized = html.escape(input_string)
    
    # Suppression des caractères de contrôle
    sanitized = re.sub(r'[\x00-\x1F\x7F]', '', sanitized)
    
    return sanitized.strip()

def validate_sql_input(input_string):
    """Validation pour prévenir l'injection SQL basique"""
    if not input_string or not isinstance(input_string, str):
        return False
    
    # Motifs dangereux pour SQL
    dangerous_patterns = [
        r'(\bDROP\b|\bDELETE\b|\bINSERT\b|\bUPDATE\b|\bSELECT\b.*\bFROM\b|\bUNION\b.*\bSELECT\b)',
        r'(\-\-|\#|\/\*)',
        r'(\bOR\b.*=.*|\bAND\b.*=.*)',
        r'(\bEXEC\b|\bEXECUTE\b|\bXP_CMDSHELL\b)'
    ]
    
    for pattern in dangerous_patterns:
        if re.search(pattern, input_string, re.IGNORECASE):
            return False
    
    return True

def validate_file_extension(filename, allowed_extensions):
    """Validation de l'extension de fichier"""
    if not filename:
        return False
    
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in allowed_extensions