FROM eclipse-temurin:17-jdk-jammy

WORKDIR /app

COPY api-gateway-service-0.0.1-SNAPSHOT.jar app.jar
COPY application.yml application.yml

EXPOSE 8080

# Run the application
ENTRYPOINT ["java", "-jar", "app.jar", "--spring.config.location=file:/app/application.properties"]

