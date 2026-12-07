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
# Vault data is persisted via the Render disk mount at /var/data (see render.yaml)
# and VAULTSHIELD_FILE. No Docker VOLUME is declared: on Render the disk is
# mounted directly at /var/data, and locally a bind mount is used instead.
EXPOSE 8090
# Listen on $PORT when set (Render), else 8090 for local runs.
ENTRYPOINT ["sh","-c","exec java -jar app.jar --server.port=${PORT:-8090}"]
