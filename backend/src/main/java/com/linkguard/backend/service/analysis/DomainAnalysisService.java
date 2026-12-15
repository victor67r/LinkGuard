
package com.linkguard.backend.service.analysis;

import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class DomainAnalysisService {

    private static final Set<String> SUSPICIOUS_KEYWORDS = Set.of(
            "login",
            "signin",
            "verify",
            "verification",
            "secure",
            "account",
            "update",
            "password",
            "wallet",
            "support",
            "confirm",
            "authenticate",
            "banking",
            "webscr",
            "recover"
    );

    private static final Set<String> KNOWN_BRANDS = Set.of(
            "paypal",
            "google",
            "amazon",
            "microsoft",
            "apple",
            "facebook",
            "instagram",
            "netflix",
            "santander",
            "bbva",
            "caixabank",
            "openbank"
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

        String host = uri.getHost();

        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException(
                    "No se ha podido identificar el dominio"
            );
        }

        host = host.toLowerCase(Locale.ROOT);

        List<String> suspiciousReasons = new ArrayList<>();

        boolean isIpAddress = isIpAddress(host);

        if (isIpAddress) {
            suspiciousReasons.add(
                    "La URL utiliza una dirección IP en lugar de un dominio"
            );
        }

        String[] domainParts = host.split("\\.");

        boolean hasManySubdomains = domainParts.length > 4;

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

        List<String> impersonatedBrands = new ArrayList<>();

        String domainWithoutTld = domainParts.length > 1
                ? String.join(
                        ".",
                        java.util.Arrays.copyOf(
                                domainParts,
                                domainParts.length - 1
                        )
                )
                : host;

        for (String brand : KNOWN_BRANDS) {
            if (domainWithoutTld.contains(brand)
                    && !domainWithoutTld.equals(brand)) {

                impersonatedBrands.add(brand);

                suspiciousReasons.add(
                        "El dominio contiene el nombre de una marca conocida: "
                                + brand
                );
            }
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

    private boolean isIpAddress(String host) {

        // Comprobación básica de IPv4.
        if (host.matches(
                "^(\\d{1,3}\\.){3}\\d{1,3}$"
        )) {
            return true;
        }

        // Comprobación de IPv6.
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
