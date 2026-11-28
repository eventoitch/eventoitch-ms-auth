package mx.edu.itch.eventoitch.autenticacion.exception;

/**
 * La petición es válida en forma pero no se puede atender, por ejemplo un tipo de usuario no permitido.
 */
public class SolicitudInvalidaException extends RuntimeException {

    public SolicitudInvalidaException(String mensaje) {
        super(mensaje);
    }
}
