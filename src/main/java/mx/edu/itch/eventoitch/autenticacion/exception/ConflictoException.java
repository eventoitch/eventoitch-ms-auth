package mx.edu.itch.eventoitch.autenticacion.exception;

/**
 * El recurso choca con otro ya existente, por ejemplo un email ya registrado.
 */
public class ConflictoException extends RuntimeException {

    public ConflictoException(String mensaje) {
        super(mensaje);
    }
}
