package mx.edu.itch.eventoitch.autenticacion.client;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Optional;

/**
 * Endpoints internos de ms-usuarios. Feign resuelve {@code ms-usuarios} con Eureka; el token de servicio y la
 * traducción de errores están en {@link UsuariosClientConfig}.
 */
@FeignClient(name = "ms-usuarios", path = "/api/v1/interno/usuarios", configuration = UsuariosClientConfig.class)
public interface UsuariosClient {

    /**
     * Crea el usuario o reactiva uno dado de baja con el mismo email o número de control.
     *
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ConflictoException          si ya existe activo
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.SolicitudInvalidaException  si ms-usuarios rechaza los datos
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios falla
     */
    @PostMapping
    UsuarioRemoto crear(@RequestBody NuevoUsuarioRemoto usuario);

    /**
     * @return vacío si el usuario no existe o está dado de baja (404 de ms-usuarios)
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios falla
     */
    @GetMapping("/{id}")
    Optional<UsuarioRemoto> buscarActivo(@PathVariable Long id);

    /**
     * Usuario activo dueño del email; es la forma de identificar a quien inicia sesión, porque el email
     * vigente lo decide ms-usuarios.
     *
     * @return vacío si ningún usuario activo tiene ese email (404 de ms-usuarios)
     * @throws mx.edu.itch.eventoitch.autenticacion.exception.ServicioNoDisponibleException si ms-usuarios falla
     */
    @GetMapping
    Optional<UsuarioRemoto> buscarActivoPorEmail(@RequestParam("email") String email);
}
