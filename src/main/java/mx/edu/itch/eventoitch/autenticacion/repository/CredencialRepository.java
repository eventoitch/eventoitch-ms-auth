package mx.edu.itch.eventoitch.autenticacion.repository;

import mx.edu.itch.eventoitch.autenticacion.entity.Credencial;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface CredencialRepository extends JpaRepository<Credencial, Long> {

    Optional<Credencial> findByUsuarioId(Long usuarioId);
}
