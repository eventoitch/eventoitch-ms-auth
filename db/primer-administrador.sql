-- Crea el primer ADMINISTRADOR. Solo se necesita una vez: despues, el administrador crea usuarios con
-- POST /api/v1/usuarios y les asigna contrasena con PUT /api/v1/auth/credenciales.
--
-- 1. Generar el hash BCrypt de la contrasena (no escribir la contrasena en este archivo):
--      htpasswd -bnBC 10 "" 'la-contrasena' | tr -d ':\n'
-- 2. Reemplazar los valores marcados y ejecutar en el servidor MySQL.

INSERT INTO eventoitch_usuarios.usuarios (nombre, apellidos, numero_control, email, tipo_usuario, estado)
VALUES ('Administrador', 'EventoITCH', 'ADMIN001', 'admin@itch.edu.mx', 'ADMINISTRADOR', 1);

INSERT INTO eventoitch_autenticacion.credenciales (usuario_id, username, password_hash)
SELECT id, email, '<HASH_BCRYPT>'
FROM eventoitch_usuarios.usuarios
WHERE email = 'admin@itch.edu.mx';
