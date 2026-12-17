
package com.linkguard.backend.service.analysis;

import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class RiskAnalysisService {

    private final UnicodeAnalysisService unicodeAnalysisService;
    private final DomainAnalysisService domainAnalysisService;
    private final UrlStructureAnalysisService urlStructureAnalysisService;

    public RiskAnalysisService(
            UnicodeAnalysisService unicodeAnalysisService,
            DomainAnalysisService domainAnalysisService,
            UrlStructureAnalysisService urlStructureAnalysisService
    ) {
        this.unicodeAnalysisService = unicodeAnalysisService;
        this.domainAnalysisService = domainAnalysisService;
        this.urlStructureAnalysisService = urlStructureAnalysisService;
    }

    public RiskAnalysisResult analyze(String url) {

        var unicodeResult = unicodeAnalysisService.analyze(url);
        var domainResult = domainAnalysisService.analyze(url);
        var structureResult = urlStructureAnalysisService.analyze(url);

        int score = 0;
        List<String> reasons = new ArrayList<>();

        // -----------------------------------------
        // Análisis Unicode
        // -----------------------------------------

        int unicodeScore = 0;

        if (unicodeResult.hasCyrillic()) {
            unicodeScore = Math.max(unicodeScore, 15);
            reasons.add("El dominio contiene caracteres cirílicos");
        }

        if (unicodeResult.hasGreek()) {
            unicodeScore = Math.max(unicodeScore, 10);
            reasons.add("El dominio contiene caracteres griegos");
        }

        if (unicodeResult.mixedScripts()) {
            unicodeScore = Math.max(unicodeScore, 25);
            reasons.add("El dominio mezcla diferentes alfabetos");
        }

        if (unicodeResult.hasConfusableCharacters()) {
            unicodeScore = Math.max(unicodeScore, 30);
            reasons.add("Se han detectado caracteres visualmente confundibles");
        }

        if (unicodeResult.usesPunycode()) {
            unicodeScore += 5;
            reasons.add("El dominio utiliza codificación Punycode");
        }

        score += unicodeScore;

        // -----------------------------------------
        // Análisis del dominio
        // -----------------------------------------

        if (domainResult.isIpAddress()) {
            score += 25;
            reasons.add("La URL utiliza una dirección IP");
        }

        if (domainResult.hasManySubdomains()) {
            score += 10;
            reasons.add("El dominio contiene demasiados subdominios");
        }

        if (domainResult.hasManyHyphens()) {
            score += 8;
            reasons.add("El dominio contiene demasiados guiones");
        }

        if (domainResult.hasSuspiciousKeywords()) {
            score += 12;
            reasons.add("El dominio contiene palabras sospechosas");
        }

        if (!domainResult.impersonatedBrands().isEmpty()) {
            score += 30;
            reasons.add(
                    "El dominio puede estar imitando una marca conocida: "
                            + String.join(", ", domainResult.impersonatedBrands())
            );
        }

        // -----------------------------------------
        // Análisis de la estructura de la URL
        // -----------------------------------------

        if (structureResult.hasSuspiciousPath()) {
            score += 10;
            reasons.add("La ruta contiene palabras sospechosas");
        }

        if (structureResult.hasSuspiciousParameters()) {
            score += 10;
            reasons.add("La URL contiene parámetros sensibles");
        }

        if (structureResult.hasExternalRedirect()) {
            score += 25;
            reasons.add("La URL contiene una redirección externa");
        }

        if (structureResult.hasEncodedTraversal()) {
            score += 20;
            reasons.add("La ruta contiene secuencias codificadas sospechosas");
        }

        // -----------------------------------------
        // Puntuación final
        // -----------------------------------------

        score = Math.min(score, 100);

        RiskLevel level = calculateRiskLevel(score);

        return new RiskAnalysisResult(
                score,
                level,
                reasons,
                unicodeResult,
                domainResult,
                structureResult
        );
    }

    private RiskLevel calculateRiskLevel(int score) {
        if (score >= 75) return RiskLevel.CRITICAL;
        if (score >= 50) return RiskLevel.HIGH;
        if (score >= 25) return RiskLevel.MEDIUM;
        return RiskLevel.LOW;
    }

    public enum RiskLevel {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    public record RiskAnalysisResult(
            int score,
            RiskLevel level,
            List<String> reasons,
            UnicodeAnalysisService.UnicodeAnalysisResult unicodeAnalysis,
            DomainAnalysisService.DomainAnalysisResult domainAnalysis,
            UrlStructureAnalysisService.UrlStructureAnalysisResult structureAnalysis
    ) {}
}
