
package com.linkguard.backend.service.analysis;

import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class UrlStructureAnalysisService {

    private static final int MAX_DECODE_PASSES = 3;

    private static final Set<String> SUSPICIOUS_PATH_KEYWORDS = Set.of(
            "login", "signin", "verify", "verification",
            "account", "password", "reset", "recover",
            "wallet", "payment", "billing", "authenticate"
    );

    private static final Set<String> SUSPICIOUS_PARAMETERS = Set.of(
            "redirect", "return", "next", "url",
            "continue", "target", "destination",
            "callback", "token", "session",
            "password", "email", "auth"
    );

    private static final Set<String> REDIRECT_PARAMETERS = Set.of(
            "redirect", "return", "next", "url",
            "continue", "target", "destination", "callback"
    );

    public UrlStructureAnalysisResult analyze(String url) {

        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException(
                    "La URL no puede estar vacía"
            );
        }

        URI uri;

        try {
            uri = new URI(url.trim());
        } catch (Exception exception) {
            throw new IllegalArgumentException(
                    "La URL no tiene un formato válido"
            );
        }

        String scheme = uri.getScheme();

        if (scheme == null
                || (!scheme.equalsIgnoreCase("http")
                && !scheme.equalsIgnoreCase("https"))) {
            throw new IllegalArgumentException(
                    "Solo se permiten URLs HTTP y HTTPS"
            );
        }

        String path = uri.getRawPath() == null
                ? ""
                : uri.getRawPath();

        String query = uri.getRawQuery() == null
                ? ""
                : uri.getRawQuery();

        List<String> suspiciousReasons = new ArrayList<>();

        // Analizar palabras sospechosas en la ruta.
        String normalizedPath = path.toLowerCase(Locale.ROOT);

        boolean hasSuspiciousPath = SUSPICIOUS_PATH_KEYWORDS.stream()
                .anyMatch(normalizedPath::contains);

        if (hasSuspiciousPath) {
            suspiciousReasons.add(
                    "La ruta contiene palabras relacionadas con operaciones sensibles"
            );
        }

        // Analizar parámetros de consulta.
        boolean hasSuspiciousParameters = false;
        boolean hasExternalRedirect = false;

        if (!query.isBlank()) {

            String[] parameters = query.split("&");

            for (String parameter : parameters) {

                String[] parts = parameter.split("=", 2);

                String key = decodeRepeatedly(parts[0])
                        .toLowerCase(Locale.ROOT);

                String value = parts.length > 1
                        ? decodeRepeatedly(parts[1])
                        : "";

                if (SUSPICIOUS_PARAMETERS.contains(key)) {
                    hasSuspiciousParameters = true;
                }

                if (REDIRECT_PARAMETERS.contains(key)
                        && isExternalRedirect(value)) {
                    hasExternalRedirect = true;
                }
            }
        }

        if (hasSuspiciousParameters) {
            suspiciousReasons.add(
                    "La URL contiene parámetros de consulta sensibles o relacionados con redirecciones"
            );
        }

        if (hasExternalRedirect) {
            suspiciousReasons.add(
                    "La URL contiene un parámetro que apunta a una dirección externa"
            );
        }

        // Detectar recorridos de directorios reales, incluso codificados.
        String decodedPath = decodeRepeatedly(path);

        boolean hasEncodedTraversal =
                containsDirectoryTraversal(path)
                || containsDirectoryTraversal(decodedPath);

        if (hasEncodedTraversal) {
            suspiciousReasons.add(
                    "La ruta contiene secuencias codificadas que pueden intentar manipular su estructura"
            );
        }

        return new UrlStructureAnalysisResult(
                path,
                query,
                hasSuspiciousPath,
                hasSuspiciousParameters,
                hasExternalRedirect,
                hasEncodedTraversal,
                suspiciousReasons
        );
    }

    /**
     * Decodifica una cadena varias veces para detectar
     * contenido oculto mediante codificación URL anidada.
     */
    private String decodeRepeatedly(String value) {

        String decoded = value;

        for (int i = 0; i < MAX_DECODE_PASSES; i++) {

            String next;

            try {
                next = URLDecoder.decode(
                        decoded,
                        StandardCharsets.UTF_8
                );
            } catch (IllegalArgumentException exception) {
                break;
            }

            if (next.equals(decoded)) {
                break;
            }

            decoded = next;
        }

        return decoded;
    }

    /**
     * Comprueba si una ruta contiene un recorrido de directorios.
     */
    private boolean containsDirectoryTraversal(String path) {

        String normalizedPath = path.toLowerCase(Locale.ROOT);

        return normalizedPath.contains("../")
                || normalizedPath.contains("..\\")
                || normalizedPath.endsWith("/..")
                || normalizedPath.endsWith("\\..");
    }

    /**
     * Detecta redirecciones hacia direcciones externas.
     */
    private boolean isExternalRedirect(String value) {

        String normalized = value.trim()
                .toLowerCase(Locale.ROOT);

        // Normalizar barras invertidas como separadores de URL.
        normalized = normalized.replace('\\', '/');

        return normalized.startsWith("http://")
                || normalized.startsWith("https://")
                || normalized.startsWith("//");
    }

    public record UrlStructureAnalysisResult(
            String path,
            String query,
            boolean hasSuspiciousPath,
            boolean hasSuspiciousParameters,
            boolean hasExternalRedirect,
            boolean hasEncodedTraversal,
            List<String> suspiciousReasons
    ) {}
}
