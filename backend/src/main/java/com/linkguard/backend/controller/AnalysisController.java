
package com.linkguard.backend.controller;

import com.linkguard.backend.dto.request.AnalyzeRequest;
import com.linkguard.backend.dto.response.AnalyzeResponse;
import com.linkguard.backend.service.analysis.RiskAnalysisService;

import jakarta.validation.Valid;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class AnalysisController {

    private final RiskAnalysisService riskAnalysisService;

    public AnalysisController(RiskAnalysisService riskAnalysisService) {
        this.riskAnalysisService = riskAnalysisService;
    }

    @PostMapping("/analyze")
    public ResponseEntity<AnalyzeResponse> analyze(
            @Valid @RequestBody AnalyzeRequest request
    ) {

        var result = riskAnalysisService.analyze(request.url());

        var unicode = result.unicodeAnalysis();
        var domain = result.domainAnalysis();
        var structure = result.structureAnalysis();

        AnalyzeResponse response = new AnalyzeResponse(
                // Resultado general
                result.score(),
                result.level().name(),
                result.reasons(),

                // Dominio
                domain.domain(),

                // Unicode
                unicode.unicodeDomain(),
                unicode.asciiDomain(),
                unicode.mixedScripts(),
                unicode.hasConfusableCharacters(),
                unicode.usesPunycode(),

                // Estructura de la URL
                structure.path(),
                structure.query(),
                structure.hasSuspiciousPath(),
                structure.hasSuspiciousParameters(),
                structure.hasExternalRedirect(),
                structure.hasEncodedTraversal(),
                structure.suspiciousReasons()
        );

        return ResponseEntity.ok(response);
    }
}
