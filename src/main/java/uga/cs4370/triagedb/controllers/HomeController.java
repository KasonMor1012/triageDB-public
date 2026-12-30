package uga.cs4370.triagedb.controllers;

import java.sql.SQLException;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.servlet.ModelAndView;

import uga.cs4370.triagedb.services.AlertService;
import uga.cs4370.triagedb.services.DashboardService;

/**
 * Home page (SOC overview) and /status (row counts per table, for debugging).
 */
@Controller
public class HomeController {

    private final DashboardService dashboardService;
    private final AlertService alertService;

    @Autowired
    public HomeController(DashboardService dashboardService, AlertService alertService) {
        this.dashboardService = dashboardService;
        this.alertService = alertService;
    }

    @GetMapping("/")
    public String root() {
        return "redirect:/home";
    }

    @GetMapping("/home")
    public ModelAndView home() {
        ModelAndView mv = new ModelAndView("home_page");
        mv.addObject("pageTitle", "Overview");
        try {
            mv.addObject("kpis", dashboardService.getKpis());
            mv.addObject("severityBars", dashboardService.getOpenAlertsBySeverity());
            mv.addObject("topHosts", dashboardService.getTopAlertHosts(5));
            mv.addObject("recentAlerts", alertService.getRecentAlerts(5));
            mv.addObject("recentDecisions", dashboardService.getRecentDecisions(5));
        } catch (SQLException e) {
            mv.addObject("errorMessage", "Database error: " + e.getMessage());
        }
        return mv;
    }

    @GetMapping("/status")
    public ModelAndView status() {
        ModelAndView mv = new ModelAndView("status_page");
        mv.addObject("pageTitle", "Database Status");
        try {
            mv.addObject("tableCounts", dashboardService.getTableCounts());
        } catch (SQLException e) {
            mv.addObject("errorMessage", "Database error: " + e.getMessage());
        }
        return mv;
    }
}