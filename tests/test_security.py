import pytest
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from app import app
from validators import validate_email, validate_password, sanitize_input, validate_sql_input
from auth import hash_password, verify_password

class TestSecurity:
    
    def setup_method(self):
        self.app = app.test_client()
        self.app.testing = True
    
    # Tests de validation d'email
    def test_valid_emails(self):
        assert validate_email("test@example.com") == True
        assert validate_email("user.name@domain.co.uk") == True
    
    def test_invalid_emails(self):
        assert validate_email("invalid") == False
        assert validate_email("invalid@") == False
        assert validate_email("@domain.com") == False
        assert validate_email("") == False
        assert validate_email(None) == False
    
    # Tests de validation de mot de passe
    def test_valid_passwords(self):
        assert validate_password("Secure123") == True
        assert validate_password("AnotherPass123") == True
    
    def test_invalid_passwords(self):
        assert validate_password("short") == False
        assert validate_password("nouppercase123") == False
        assert validate_password("NOLOWERCASE123") == False
        assert validate_password("NoNumbersHere") == False
        assert validate_password("") == False
    
    # Tests de sanitization
    def test_sanitize_input(self):
        dangerous_input = '<script>alert("XSS")</script>'
        sanitized = sanitize_input(dangerous_input)
        assert '<script>' not in sanitized
        assert '&lt;script&gt;' in sanitized
    
    # Tests d'injection SQL
    def test_sql_injection_prevention(self):
        sql_injection_attempts = [
            "'; DROP TABLE users; --",
            "OR 1=1",
            "UNION SELECT * FROM passwords",
            "admin' --"
        ]
        
        for attempt in sql_injection_attempts:
            assert validate_sql_input(attempt) == False
    
    # Tests d'authentification
    def test_password_hashing(self):
        password = "MySecurePassword123"
        hashed = hash_password(password)
        
        # Vérifier que le hash est différent du mot de passe original
        assert password not in hashed
        assert ':' in hashed  # Doit contenir le salt
        
        # Vérifier que la vérification fonctionne
        assert verify_password(hashed, password) == True
        assert verify_password(hashed, "wrongpassword") == False
    
    def test_authentication_required(self):
        # Test sans token
        response = self.app.get('/api/users')
        assert response.status_code == 401
    
    def test_admin_authorization(self):
        # Test avec token utilisateur normal (non admin)
        # Cette partie nécessiterait un token valide pour un utilisateur non-admin
        headers = {'Authorization': 'Bearer invalid_token'}
        response = self.app.get('/api/users', headers=headers)
        assert response.status_code in [401, 403]
    
    # Tests XSS
    def test_xss_prevention_in_search(self):
        xss_payload = '<script>alert("XSS")</script>'
        
        headers = {'Authorization': 'Bearer test_token'}
        response = self.app.get(f'/api/search?q={xss_payload}', headers=headers)
        
        # Vérifier que la réponse ne contient pas le payload non échappé
        if response.status_code == 200:
            response_data = response.get_data(as_text=True)
            assert '<script>' not in response_data
    
    # Tests de validation d'entrée
    def test_input_validation_profile_update(self):
        invalid_data = {
            "email": "invalid-email",
            "new_password": "weak"
        }
        
        headers = {'Authorization': 'Bearer test_token'}
        response = self.app.post('/api/profile', 
                               json=invalid_data, 
                               headers=headers,
                               content_type='application/json')
        
        # Doit retourner une erreur de validation
        assert response.status_code == 400

if __name__ == '__main__':
    pytest.main([__file__, '-v'])