# Etapa de compilacion: usa el wrapper del repo para fijar la version de Maven.
FROM eclipse-temurin:17-jdk-jammy AS builder
WORKDIR /build
COPY mvnw pom.xml ./
COPY .mvn .mvn
RUN chmod +x mvnw && ./mvnw dependency:go-offline -B -q
COPY src src
RUN ./mvnw package -DskipTests -B -q

# Etapa de ejecucion: solo el JRE y el jar.
FROM eclipse-temurin:17-jre-jammy
WORKDIR /app
COPY --from=builder /build/target/*.jar app.jar
EXPOSE 8082
ENTRYPOINT ["java", "-jar", "app.jar"]
