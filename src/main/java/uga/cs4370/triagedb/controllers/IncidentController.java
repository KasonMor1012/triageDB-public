package uga.cs4370.triagedb.controllers;

import java.sql.SQLException;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.bind.annotation.RequestParam;

import uga.cs4370.triagedb.models.Incident;
import uga.cs4370.triagedb.services.AlertService;
import uga.cs4370.triagedb.services.IncidentService;
import java.io.IOException;
import uga.cs4370.triagedb.services.GeminiService;

/**
 * Incident list (/incidents) and Incident Workspace (/incidents/{id}) pages.
 */
@Controller
@RequestMapping("/incidents")
public class IncidentController {

    private final IncidentService incidentService;
    private final AlertService alertService;
    private final GeminiService geminiService;

    @Autowired
    public IncidentController(IncidentService incidentService, AlertService alertService,
                            GeminiService geminiService) {
        this.incidentService = incidentService;
        this.alertService = alertService;
        this.geminiService = geminiService;
    }

    @GetMapping
    public ModelAndView list() {
        ModelAndView mv = new ModelAndView("incidents_page");
        mv.addObject("pageTitle", "Incidents");
        try {
            mv.addObject("incidents", incidentService.getIncidents());
        } catch (SQLException e) {
            mv.addObject("errorMessage", "Database error: " + e.getMessage());
        }
        return mv;
    }

    @GetMapping("/{incidentId}")
    public ModelAndView workspace(@PathVariable("incidentId") long incidentId) {
        ModelAndView mv = new ModelAndView("incident_page");
        try {
            Incident incident = incidentService.getIncident(incidentId);
            if (incident == null) {
                mv.setViewName("error_page");
                mv.addObject("pageTitle", "Not found");
                mv.addObject("errorMessage", "Incident #" + incidentId + " does not exist.");
                return mv;
            }
            mv.addObject("pageTitle", "Incident #" + incidentId);
            mv.addObject("incident", incident);
            mv.addObject("hasSummary", incidentService.hasAiSummary(incidentId));
            mv.addObject("alerts", alertService.getAlertsForIncident(incidentId));
            mv.addObject("timeline", incidentService.getTimeline(incidentId));
        } catch (SQLException e) {
            mv.addObject("pageTitle", "Incident #" + incidentId);
            mv.addObject("errorMessage", "Database error: " + e.getMessage());
        }
        return mv;
    }

    @PostMapping("/{incidentId}/delete")
    public String delete(@PathVariable("incidentId") long incidentId,
                        RedirectAttributes redirectAttributes) {
        try {
            boolean deleted = incidentService.deleteIncident(incidentId);
            if (!deleted) {
                redirectAttributes.addFlashAttribute("errorMessage",
                        "Incident #" + incidentId + " does not exist.");
            }
        } catch (SQLException e) {
            redirectAttributes.addFlashAttribute("errorMessage",
                    "Could not delete incident: " + e.getMessage());
        }
        return "redirect:/incidents";
    }

    @PostMapping("/{incidentId}/status")
    public String updateStatus(@PathVariable("incidentId") long incidentId,
                            @RequestParam("status") String status,
                            RedirectAttributes redirectAttributes) {
        if (!java.util.List.of("open", "investigating", "contained", "closed").contains(status)) {
            redirectAttributes.addFlashAttribute("errorMessage", "Invalid status.");
            return "redirect:/incidents/" + incidentId;
        }
        try {
            if (!incidentService.updateStatus(incidentId, status)) {
                redirectAttributes.addFlashAttribute("errorMessage",
                        "Incident #" + incidentId + " does not exist.");
                return "redirect:/incidents";
            }
        } catch (SQLException e) {
            redirectAttributes.addFlashAttribute("errorMessage",
                    "Could not update status: " + e.getMessage());
        }
        return "redirect:/incidents/" + incidentId;
    }


    @PostMapping("/{incidentId}/summary")
    public String summarize(@PathVariable("incidentId") long incidentId,
                            RedirectAttributes redirectAttributes) {
        try {
            if (incidentService.hasAiSummary(incidentId)) {
                return "redirect:/incidents/" + incidentId; 
            }
            String prompt = incidentService.buildSummaryPrompt(incidentId);
            if (prompt == null) {
                redirectAttributes.addFlashAttribute("errorMessage",
                        "Incident #" + incidentId + " does not exist.");
                return "redirect:/incidents";
            }
            incidentService.saveAiSummary(incidentId, geminiService.summarize(prompt));
        } catch (SQLException e) {
            redirectAttributes.addFlashAttribute("errorMessage", "Database error: " + e.getMessage());
        } catch (IllegalStateException | IOException e) {
            redirectAttributes.addFlashAttribute("errorMessage", "AI summary failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            redirectAttributes.addFlashAttribute("errorMessage", "AI summary was interrupted.");
        }
        return "redirect:/incidents/" + incidentId;
    }
}
