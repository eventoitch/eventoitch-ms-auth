package mx.edu.itch.eventoitch.autenticacion.entity;

/**
 * Tipos de usuario aceptados en el autorregistro. ms-usuarios es el dueño del catálogo; las respuestas de
 * ms-usuarios y el claim {@code rol} se manejan como texto para no romper el login si el catálogo crece.
 */
public enum TipoUsuario {
    ESTUDIANTE,
    DOCENTE,
    ADMINISTRADOR,
    ORGANIZADOR,
    INVITADO
}
