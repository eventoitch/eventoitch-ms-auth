-- Esquema de la base de datos de ms-autenticacion (MySQL 8).
CREATE DATABASE IF NOT EXISTS eventoitch_autenticacion
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE eventoitch_autenticacion;

CREATE TABLE IF NOT EXISTS credenciales (
  id             BIGINT       NOT NULL AUTO_INCREMENT,
  usuario_id     BIGINT       NOT NULL,
  username       VARCHAR(150) NOT NULL,
  password_hash  VARCHAR(60)  NOT NULL,
  ultimo_acceso  DATETIME(6)  NULL,
  token_activo   CHAR(64)     NULL,
  PRIMARY KEY (id),
  CONSTRAINT uk_credenciales_usuario_id UNIQUE (usuario_id)
);
