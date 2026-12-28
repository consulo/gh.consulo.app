package app.consulo.gh;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class GhConsuloApplication {
    public static void main(String[] args) {
        SpringApplication.run(GhConsuloApplication.class, args);
    }
}
