# VaultShield — Spring Boot password manager
# Usage:  mvn -q package -DskipTests  then  docker build -t vaultshield .
#         docker run -p 8090:8090 -v vaultdata:/root/.vaultshield vaultshield
FROM eclipse-temurin:21-jdk AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -q dependency:go-offline
COPY src ./src
RUN mvn -q package -DskipTests

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /app/target/*.jar app.jar
# Vault data lives in a mountable volume, never in the image.
VOLUME ["/root/.vaultshield"]
EXPOSE 8090
# Listen on $PORT when set (Render), else 8090 for local runs.
ENTRYPOINT ["sh","-c","exec java -jar app.jar --server.port=${PORT:-8090}"]
