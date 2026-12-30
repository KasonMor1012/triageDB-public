package uga.cs4370.triagedb.controllers;

import java.sql.SQLException;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.servlet.ModelAndView;

import uga.cs4370.triagedb.services.DetectorService;

/**
 * Detector Metrics page (/detectors).
 */
@Controller
public class DetectorController {

    private final DetectorService detectorService;

    @Autowired
    public DetectorController(DetectorService detectorService) {
        this.detectorService = detectorService;
    }

    @GetMapping("/detectors")
    public ModelAndView detectors() {
        ModelAndView mv = new ModelAndView("detectors_page");
        mv.addObject("pageTitle", "Detector Metrics");
        try {
            mv.addObject("detectors", detectorService.getStats());
        } catch (SQLException e) {
            mv.addObject("errorMessage", "Database error: " + e.getMessage());
        }
        return mv;
    }
}
