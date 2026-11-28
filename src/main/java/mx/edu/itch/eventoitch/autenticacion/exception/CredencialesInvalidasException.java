package mx.edu.itch.eventoitch.autenticacion.exception;

/**
 * Usuario, contraseña o token incorrectos. El mensaje es genérico a propósito para no revelar qué falló.
 */
public class CredencialesInvalidasException extends RuntimeException {

    public CredencialesInvalidasException(String mensaje) {
        super(mensaje);
    }
}
