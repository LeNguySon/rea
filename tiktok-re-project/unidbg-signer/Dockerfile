FROM maven:3.9.9-eclipse-temurin-21@sha256:3a4ab3276a087bf276f79cae96b1af04f53731bec53fb2e651aca79e4b10211e AS build
WORKDIR /src
COPY pom.xml .
COPY src ./src
RUN mvn -q -DskipTests package

FROM eclipse-temurin:21-jre-jammy
WORKDIR /opt/metasec
RUN groupadd --system metasec && useradd --system --gid metasec --home-dir /opt/metasec metasec
COPY --from=build /src/target/tiktok-metasec-encryption.jar /opt/metasec/app.jar
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends unzip curl libstdc++6 \
 && rm -rf /var/lib/apt/lists/* \
 && unzip -j -o /opt/metasec/app.jar "natives/linux_64/*.so" -d /usr/lib || true \
 && ldconfig \
 && chown -R metasec:metasec /opt/metasec
USER metasec
EXPOSE 5099
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
  CMD curl -fsS http://127.0.0.1:5099/health || exit 1
CMD ["java", "-XX:+UseG1GC", "-XX:MaxGCPauseMillis=50", "-XX:G1PeriodicGCInterval=60000", "-Dmetasec.bind=0.0.0.0", "-jar", "/opt/metasec/app.jar", "5099"]
