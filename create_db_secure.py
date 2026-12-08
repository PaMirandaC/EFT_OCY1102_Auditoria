import sqlite3
import os
from werkzeug.security import generate_password_hash

conn = sqlite3.connect('example_secure.db')
c = conn.cursor()

c.execute('''
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    )
''')

# Las contraseñas ya NO están hardcodeadas: se leen desde variables de entorno.
# Si no existen, se generan contraseñas aleatorias y se muestran UNA sola vez.
admin_pass = os.environ.get('ADMIN_PASSWORD')
user_pass = os.environ.get('USER_PASSWORD')

if not admin_pass:
    admin_pass = os.urandom(8).hex()
    print(f"[AVISO] Contraseña generada para 'admin': {admin_pass}")
if not user_pass:
    user_pass = os.urandom(8).hex()
    print(f"[AVISO] Contraseña generada para 'user': {user_pass}")

c.execute('''
    INSERT INTO users (username, password, role) VALUES (?, ?, ?)
''', ('admin', generate_password_hash(admin_pass), 'admin'))

c.execute('''
    INSERT INTO users (username, password, role) VALUES (?, ?, ?)
''', ('user', generate_password_hash(user_pass), 'user'))

c.execute('''
    CREATE TABLE comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        comment TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )
''')

conn.commit()
conn.close()
print("Base de datos segura creada con éxito.")