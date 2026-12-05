package mx.edu.itch.eventoitch.autenticacion.service;

import mx.edu.itch.eventoitch.autenticacion.dto.CambioPasswordRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.CredencialRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.LoginRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RefreshRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.RegistroRequest;
import mx.edu.itch.eventoitch.autenticacion.dto.TokenResponse;

/**
 * Ciclo de vida de la sesión: registro, login, renovación y cierre. Cada usuario tiene una sola sesión;
 * abrir una nueva invalida el refresh token de la anterior.
 */
public interface AutenticacionService {

    /**
     * Crea el usuario en ms-usuarios como ESTUDIANTE, guarda sus credenciales y abre su sesión. Los demás
     * tipos (INVITADO, DOCENTE, ORGANIZADOR, ADMINISTRADOR) los da de alta un administrador.
     *
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException  si el tipo no admite autorregistro
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ConflictoException          si el usuario ya existe activo
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    TokenResponse registrar(RegistroRequest request);

    /**
     * Asigna o restablece la contraseña de un usuario activo de ms-usuarios y cierra su sesión abierta.
     * Es la forma de dar acceso a los usuarios que crea el administrador (DOCENTE, ORGANIZADOR, etc.).
     *
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.RecursoNoEncontradoException  si el usuario no existe o está inactivo
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    void asignarCredencial(CredencialRequest request);

    /**
     * Identifica al usuario por su email vigente en ms-usuarios, verifica la contraseña y toma su rol actual.
     * Un email anterior (cambiado por el administrador) ya no sirve para entrar.
     *
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.CredencialesInvalidasException si el email no es
     *         el vigente de un usuario activo o la contraseña no coincide
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    TokenResponse login(LoginRequest request);

    /**
     * Emite un par nuevo e invalida el refresh usado (rotación). Si llega un refresh ya rotado, se asume
     * que fue robado y se cierra la sesión completa.
     *
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.CredencialesInvalidasException si el refresh es
     *         inválido, expiró, ya se usó o el usuario fue dado de baja
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    TokenResponse refrescar(RefreshRequest request);

    /**
     * Invalida el refresh token vigente. El access token sigue siendo válido hasta que expire.
     */
    void cerrarSesion(Long usuarioId);

    /**
     * Cambia la contraseña del propio usuario tras verificar la actual, y abre una sesión nueva: la del
     * dispositivo que hizo el cambio sigue, y cualquier otra queda cerrada (su refresh deja de servir).
     *
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException si la contraseña actual no
     *         coincide o la nueva es igual a la actual
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.CredencialesInvalidasException si el usuario no tiene
     *         credencial o fue dado de baja
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios no responde
     */
    TokenResponse cambiarPassword(Long usuarioId, CambioPasswordRequest request);
}
