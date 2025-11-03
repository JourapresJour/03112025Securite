# SafeVault - Application Sécurisée

## Description
Application web sécurisée développée avec Flask implémentant les meilleures pratiques de sécurité.

## Fonctionnalités de Sécurité Implémentées

### 1. Prévention des Injections SQL
- Utilisation de requêtes paramétrées
- Validation des entrées utilisateur
- Échappement des caractères dangereux

### 2. Authentification et Autorisation
- Hash sécurisé des mots de passe (PBKDF2)
- Tokens JWT pour l'authentification
- RBAC (Role-Based Access Control)
- Sessions sécurisées

### 3. Prévention XSS
- Sanitization des entrées utilisateur
- Échappement HTML automatique
- Validation des données

### 4. Validation des Entrées
- Validation email et mot de passe
- Sanitization des chaînes de caractères
- Protection contre les attaques par injection

## Installation

1. Cloner le repository
```bash
git clone https://github.com/votre-username/safevault.git
cd safevault