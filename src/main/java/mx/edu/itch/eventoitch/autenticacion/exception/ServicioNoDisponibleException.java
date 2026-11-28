package mx.edu.itch.eventoitch.autenticacion.exception;

/**
 * Un microservicio del que depende esta operación no respondió o falló.
 */
public class ServicioNoDisponibleException extends RuntimeException {

    public ServicioNoDisponibleException(String mensaje) {
        super(mensaje);
    }

    public ServicioNoDisponibleException(String mensaje, Throwable causa) {
        super(mensaje, causa);
    }
}
