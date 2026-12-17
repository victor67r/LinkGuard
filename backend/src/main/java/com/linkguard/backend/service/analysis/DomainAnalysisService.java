
package com.linkguard.backend.service.analysis;

import com.google.common.net.InternetDomainName;
import org.springframework.stereotype.Service;

import java.net.IDN;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class DomainAnalysisService {

    private static final Set<String> SUSPICIOUS_KEYWORDS = Set.of(
            "login", "signin", "verify", "verification", "secure",
            "account", "update", "password", "wallet", "support",
            "confirm", "authenticate", "banking", "webscr", "recover"
    );

    private static final Set<String> KNOWN_BRANDS = Set.of(
            "paypal", "google", "amazon", "microsoft", "apple",
            "facebook", "instagram", "netflix", "santander",
            "bbva", "caixabank", "openbank"
    );

    public DomainAnalysisResult analyze(String url) {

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

        if (scheme == null ||
                (!scheme.equalsIgnoreCase("http")
                && !scheme.equalsIgnoreCase("https"))) {
            throw new IllegalArgumentException(
                    "Solo se permiten URLs HTTP y HTTPS"
            );
        }

        String host = extractHost(uri);

        List<String> suspiciousReasons = new ArrayList<>();

        boolean isIpAddress = isIpAddress(host);

        if (isIpAddress) {
            suspiciousReasons.add(
                    "La URL utiliza una dirección IP en lugar de un dominio"
            );
        }

        int registrableDomainIndex = isIpAddress
                ? -1
                : getRegistrableDomainIndex(host);

        boolean hasManySubdomains = registrableDomainIndex > 2;

        if (hasManySubdomains) {
            suspiciousReasons.add(
                    "El dominio contiene un número elevado de subdominios"
            );
        }

        long hyphenCount = host.chars()
                .filter(character -> character == '-')
                .count();

        boolean hasManyHyphens = hyphenCount >= 3;

        if (hasManyHyphens) {
            suspiciousReasons.add(
                    "El dominio contiene demasiados guiones"
            );
        }

        boolean hasSuspiciousKeywords = false;

        for (String keyword : SUSPICIOUS_KEYWORDS) {
            if (host.contains(keyword)) {
                hasSuspiciousKeywords = true;

                suspiciousReasons.add(
                        "El dominio contiene una palabra sospechosa: "
                                + keyword
                );
            }
        }

        List<String> impersonatedBrands = detectImpersonatedBrands(
                host,
                isIpAddress,
                registrableDomainIndex
        );

        for (String brand : impersonatedBrands) {
            suspiciousReasons.add(
                    "El dominio puede estar imitando una marca conocida: "
                            + brand
            );
        }

        return new DomainAnalysisResult(
                host,
                isIpAddress,
                hasManySubdomains,
                hasManyHyphens,
                hasSuspiciousKeywords,
                impersonatedBrands,
                suspiciousReasons,
                !suspiciousReasons.isEmpty()
        );
    }

    /**
     * Obtiene el índice de la primera etiqueta del dominio
     * registrable utilizando la Public Suffix List de Guava.
     *
     * Ejemplos:
     * paypal.com        -> 0
     * paypal.co.uk      -> 0
     * secure.paypal.com -> 1
     * a.b.example.com   -> 2
     *
     * Si la extensión no está reconocida, utiliza una
     * aproximación basada en las dos últimas etiquetas.
     */
    private int getRegistrableDomainIndex(String host) {

        String[] labels = host.split("\\.");

        if (labels.length < 2) {
            return -1;
        }

        try {
            InternetDomainName domain = InternetDomainName.from(host);

            if (domain.isUnderPublicSuffix()) {
                InternetDomainName registrableDomain =
                        domain.topPrivateDomain();

                return labels.length - registrableDomain.parts().size();
            }

        } catch (IllegalArgumentException ignored) {
            // Se utilizará la aproximación inferior.
        }

        return labels.length - 2;
    }

    /**
     * Detecta marcas conocidas en el dominio registrable
     * o en sus subdominios.
     */
    private List<String> detectImpersonatedBrands(
            String host,
            boolean isIpAddress,
            int registrableDomainIndex
    ) {

        List<String> impersonatedBrands = new ArrayList<>();

        if (isIpAddress || registrableDomainIndex < 0) {
            return impersonatedBrands;
        }

        String[] labels = host.split("\\.");

        String mainDomainLabel = labels[registrableDomainIndex];

        for (String brand : KNOWN_BRANDS) {

            boolean detected = false;

            // Comprobar el dominio registrable.
            // paypal.com no se marca.
            // paypal-security.com sí se marca.
            if (!mainDomainLabel.equals(brand)
                    && containsBrandAsSeparateToken(
                            mainDomainLabel, brand)) {
                detected = true;
            }

            // Comprobar los subdominios.
            // Ejemplo: secure-paypal.example.com
            for (int i = 0; i < registrableDomainIndex; i++) {

                if (containsBrandAsSeparateToken(labels[i], brand)) {
                    detected = true;
                    break;
                }
            }

            if (detected) {
                impersonatedBrands.add(brand);
            }
        }

        return impersonatedBrands;
    }

    /**
     * Solo considera la marca cuando aparece como una etiqueta
     * independiente o separada por guiones.
     *
     * paypal-security -> true
     * secure-paypal   -> true
     * paypal          -> true
     * notpaypal       -> false
     */
    private boolean containsBrandAsSeparateToken(
            String label,
            String brand
    ) {

        String[] tokens = label.split("-");

        for (String token : tokens) {
            if (token.equals(brand)) {
                return true;
            }
        }

        return false;
    }

    private String extractHost(URI uri) {

        String authority = uri.getRawAuthority();

        if (authority == null || authority.isBlank()) {
            throw new IllegalArgumentException(
                    "No se ha podido identificar el dominio"
            );
        }

        if (authority.contains("@")) {
            throw new IllegalArgumentException(
                    "La URL no puede contener credenciales"
            );
        }

        String host;

        // Tratamiento de direcciones IPv6.
        if (authority.startsWith("[")) {

            int closingBracket = authority.indexOf(']');

            if (closingBracket == -1) {
                throw new IllegalArgumentException(
                        "La dirección IPv6 no es válida"
                );
            }

            host = authority.substring(1, closingBracket);

            String remaining = authority.substring(closingBracket + 1);

            if (!remaining.isEmpty()
                    && !remaining.matches(":\\d+")) {
                throw new IllegalArgumentException(
                        "El puerto de la URL no es válido"
                );
            }

            return host.toLowerCase(Locale.ROOT);
        }

        int firstColon = authority.indexOf(':');
        int lastColon = authority.lastIndexOf(':');

        if (firstColon != lastColon) {
            throw new IllegalArgumentException(
                    "La dirección IPv6 debe utilizar corchetes"
            );
        }

        if (lastColon != -1) {

            String port = authority.substring(lastColon + 1);

            if (port.isEmpty() || !port.matches("\\d+")) {
                throw new IllegalArgumentException(
                        "El puerto de la URL no es válido"
                );
            }

            host = authority.substring(0, lastColon);

        } else {
            host = authority;
        }

        if (host.isBlank()) {
            throw new IllegalArgumentException(
                    "No se ha podido identificar el dominio"
            );
        }

        try {
            return IDN.toASCII(
                    host,
                    IDN.USE_STD3_ASCII_RULES
            ).toLowerCase(Locale.ROOT);

        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    "El dominio proporcionado no es válido"
            );
        }
    }

    private boolean isIpAddress(String host) {

        if (host.matches("^(\\d{1,3}\\.){3}\\d{1,3}$")) {
            return true;
        }

        return host.contains(":");
    }

    public record DomainAnalysisResult(
            String domain,
            boolean isIpAddress,
            boolean hasManySubdomains,
            boolean hasManyHyphens,
            boolean hasSuspiciousKeywords,
            List<String> impersonatedBrands,
            List<String> suspiciousReasons,
            boolean suspicious
    ) {}
}
