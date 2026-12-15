
package com.linkguard.backend.service.analysis;

import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class RiskAnalysisService {

    private final UnicodeAnalysisService unicodeAnalysisService;
    private final DomainAnalysisService domainAnalysisService;

    public RiskAnalysisService(
            UnicodeAnalysisService unicodeAnalysisService,
            DomainAnalysisService domainAnalysisService
    ) {
        this.unicodeAnalysisService = unicodeAnalysisService;
        this.domainAnalysisService = domainAnalysisService;
    }

    public RiskAnalysisResult analyze(String url) {

        var unicodeResult = unicodeAnalysisService.analyze(url);
        var domainResult = domainAnalysisService.analyze(url);

        int score = 0;
        List<String> reasons = new ArrayList<>();

        // Análisis Unicode.
        if (unicodeResult.hasCyrillic()) {
            score += 25;
            reasons.add("El dominio contiene caracteres cirílicos");
        }

        if (unicodeResult.hasGreek()) {
            score += 20;
            reasons.add("El dominio contiene caracteres griegos");
        }

        if (unicodeResult.mixedScripts()) {
            score += 25;
            reasons.add("El dominio mezcla diferentes alfabetos");
        }

        if (unicodeResult.hasConfusableCharacters()) {
            score += 30;
            reasons.add("Se han detectado caracteres visualmente confundibles");
        }

        if (unicodeResult.usesPunycode()) {
            score += 15;
            reasons.add("El dominio utiliza codificación Punycode");
        }

        // Análisis del dominio.
        if (domainResult.isIpAddress()) {
            score += 30;
            reasons.add("La URL utiliza una dirección IP");
        }

        if (domainResult.hasManySubdomains()) {
            score += 15;
            reasons.add("El dominio contiene demasiados subdominios");
        }

        if (domainResult.hasManyHyphens()) {
            score += 10;
            reasons.add("El dominio contiene demasiados guiones");
        }

        if (domainResult.hasSuspiciousKeywords()) {
            score += 15;
            reasons.add("El dominio contiene palabras sospechosas");
        }

        if (!domainResult.impersonatedBrands().isEmpty()) {
            score += 30;
            reasons.add("El dominio puede estar imitando una marca conocida");
        }

        score = Math.min(score, 100);

        RiskLevel level = calculateRiskLevel(score);

        return new RiskAnalysisResult(
                score,
                level,
                reasons,
                unicodeResult,
                domainResult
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
            DomainAnalysisService.DomainAnalysisResult domainAnalysis
    ) {}
}
