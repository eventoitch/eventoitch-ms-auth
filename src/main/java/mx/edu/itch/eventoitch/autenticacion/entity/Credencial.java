package mx.edu.itch.eventoitch.autenticacion.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

/**
 * Credenciales de acceso de un usuario de ms-usuarios (entidad Autenticación del documento del proyecto).
 * No guarda el rol: ms-usuarios es el dueño de {@code tipoUsuario} y se consulta en cada emisión de tokens.
 */
@Entity
@Table(name = "credenciales")
@Getter
@Setter
@NoArgsConstructor
public class Credencial {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "usuario_id", nullable = false, unique = true)
    private Long usuarioId;

    @Column(nullable = false, length = 150)
    private String username;

    @Column(name = "password_hash", nullable = false, length = 60)
    private String passwordHash;

    @Column(name = "ultimo_acceso")
    private Instant ultimoAcceso;

    @Column(name = "token_activo", length = 64)
    private String tokenActivo;
}
