package mx.edu.itch.eventoitch.autenticacion;

import mx.edu.itch.eventoitch.autenticacion.config.CookieProperties;
import mx.edu.itch.eventoitch.autenticacion.config.JwtProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.cloud.openfeign.EnableFeignClients;

@SpringBootApplication
@EnableFeignClients
@EnableConfigurationProperties({JwtProperties.class, CookieProperties.class})
public class MsAutenticacionApplication {

    public static void main(String[] args) {
        SpringApplication.run(MsAutenticacionApplication.class, args);
    }
}
