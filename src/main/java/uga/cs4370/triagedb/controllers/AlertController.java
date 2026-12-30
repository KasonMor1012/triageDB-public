package uga.cs4370.triagedb.controllers;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.List;

import jakarta.servlet.http.HttpSession;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import uga.cs4370.triagedb.models.AlertSummary;
import uga.cs4370.triagedb.models.Option;
import uga.cs4370.triagedb.models.TouchRow;
import uga.cs4370.triagedb.services.AlertService;
import uga.cs4370.triagedb.services.GeminiService;

@Controller
@RequestMapping("/alerts")
public class AlertController {

    private static final List<Option> VERDICTS = List.of(
            new Option("true_positive", "True positive"),
            new Option("false_positive", "False positive"),
            new Option("benign_true_positive", "Benign true positive"),
            new Option("escalate", "Escalate"),
            new Option("needs_info", "Needs info")
    );

    private static final int MAX_PROMPT_ROWS = 40;

    private final AlertService alertService;
    private final GeminiService geminiService;

    public AlertController(AlertService alertService, GeminiService geminiService) {
        this.alertService = alertService;
        this.geminiService = geminiService;
    }

    @GetMapping
    public ModelAndView queue(
            @RequestParam(name = "all", defaultValue = "false") boolean all) {
        ModelAndView page = new ModelAndView("alerts_page");
        page.addObject("pageTitle", "Alert Queue");
        page.addObject("showingAll", all);
        page.addObject("alertCount", 0);

        try {
            List<AlertSummary> alerts = alertService.getQueue(all);
            page.addObject("alerts", alerts);
            page.addObject("alertCount", alerts.size());
        } catch (SQLException e) {
            page.addObject("errorMessage", "Could not load the alert queue.");
        }

        return page;
    }

    @GetMapping("/{alertId}")
    public ModelAndView detail(
            @PathVariable("alertId") long alertId,
            @RequestParam(name = "window", defaultValue = "60") int window,
            @RequestParam(name = "error", required = false) String error,
            @RequestParam(name = "saved", required = false) String saved,
            HttpSession session) {
        ModelAndView page = new ModelAndView("alert_page");
        int minutes = Math.max(1, Math.min(window, 1440));
        page.addObject("window", minutes);
        page.addObject("pageTitle", "Alert #" + alertId);

        try {
            AlertSummary alert = alertService.getAlert(alertId);
            if (alert == null) {
                page.setViewName("error_page");
                page.addObject("pageTitle", "Not found");
                page.addObject("errorMessage", "Alert #" + alertId + " does not exist.");
                return page;
            }

            page.addObject("alert", alert);
            page.addObject("events", alertService.getEvents(alertId));
            page.addObject("decisions", alertService.getDecisions(alertId));
            page.addObject("touches", alertService.getAccountTouches(alertId, minutes));
            page.addObject("verdicts", VERDICTS);

            Object decisionToken = session.getAttribute(AuthController.DECISION_TOKEN);
            boolean signedIn = session.getAttribute(AuthController.ANALYST_ID) instanceof Long
                    && decisionToken instanceof String;
            page.addObject("signedIn", signedIn);
            if (signedIn) {
                page.addObject("decisionToken", decisionToken);
            }
        } catch (SQLException e) {
            page.addObject("errorMessage", "Could not load the alert details.");
            return page;
        }

        if (error != null && !error.isBlank()) {
            page.addObject("errorMessage", error);
        }
        if (saved != null) {
            page.addObject("successMessage", "Decision saved.");
        }

        return page;
    }

    @PostMapping("/{alertId}/decision")
    public String addDecision(
            @PathVariable("alertId") long alertId,
            HttpSession session,
            @RequestParam(name = "token", required = false) String token,
            @RequestParam("verdict") String verdict,
            @RequestParam(name = "notes", required = false) String notes) {
        if (!(session.getAttribute(AuthController.ANALYST_ID) instanceof Long analystId)) {
            return "redirect:/login";
        }
        if (token == null || !token.equals(session.getAttribute(AuthController.DECISION_TOKEN))) {
            return decisionError(alertId, "Please reload the page and try again.");
        }
        if (VERDICTS.stream().noneMatch(option -> verdict.equals(option.getValue()))) {
            return decisionError(alertId, "Choose a valid verdict.");
        }
        if (notes != null && notes.length() > 1000) {
            return decisionError(alertId, "Notes must be 1,000 characters or fewer.");
        }

        try {
            alertService.addDecision(alertId, analystId, verdict, notes);
            return "redirect:/alerts/" + alertId + "?saved=1";
        } catch (SQLException e) {
            return decisionError(alertId, "Could not save the decision.");
        }
    }

    @PostMapping("/{alertId}/explain")
    public String explain(
            @PathVariable("alertId") long alertId,
            HttpSession session,
            @RequestParam(name = "token", required = false) String token,
            @RequestParam(name = "window", defaultValue = "60") int window,
            RedirectAttributes redirectAttributes) {
        if (!(session.getAttribute(AuthController.ANALYST_ID) instanceof Long)) {
            return "redirect:/login";
        }
        if (token == null || !token.equals(session.getAttribute(AuthController.DECISION_TOKEN))) {
            return decisionError(alertId, "Please reload the page and try again.");
        }

        int minutes = Math.max(1, Math.min(window, 1440));
        try {
            List<TouchRow> touches = alertService.getAccountTouches(alertId, minutes);
            String text = touches.isEmpty()
                    ? "No attributed account activity in the last " + minutes
                        + " minutes, so there is nothing to explain."
                    : "Based on the last " + minutes + " minutes of activity:\n"
                        + geminiService.summarize(buildPrompt(touches, minutes));
            redirectAttributes.addFlashAttribute("aiExplanation", text);
        } catch (SQLException e) {
            return decisionError(alertId, "Could not load the account activity.");
        } catch (IllegalStateException | IOException e) {
            return decisionError(alertId, "AI explanation failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return decisionError(alertId, "AI explanation was interrupted.");
        }
        return "redirect:/alerts/" + alertId + "?window=" + minutes;
    }

    private static String buildPrompt(List<TouchRow> touches, int minutes) {
        StringBuilder sb = new StringBuilder();
        sb.append("You are a SOC analyst assistant. Below is the network activity of one account in the ")
          .append(minutes).append(" minutes ending at the flow that triggered a security alert. ")
          .append("A host shown as (external) is not in the internal inventory. ")
          .append("Using ONLY the rows provided: (1) summarize in 2 to 3 sentences what the account did; ")
          .append("(2) list any unusual targets and say why, for example external destinations, uncommon ")
          .append("ports, or unusually large byte counts compared with the other rows; (3) suggest one ")
          .append("next check. Do not invent hosts, users, or facts that are not in the data. If nothing ")
          .append("looks unusual, say so. Plain text, no markdown, under 150 words.\n\n")
          .append("Account: ").append(touches.get(0).getUsername()).append("\nActivity rows:\n");

        int shown = Math.min(touches.size(), MAX_PROMPT_ROWS);
        for (TouchRow t : touches.subList(0, shown)) {
            sb.append("- ").append(t.getIp()).append(" (").append(t.getHost()).append(") port ")
              .append(t.getPort()).append(" service ").append(t.getService()).append(", ")
              .append(t.getFlows()).append(" flow(s), first ").append(t.getFirstSeen())
              .append(", last ").append(t.getLastSeen()).append(", bytes sent ")
              .append(t.getBytesSent()).append('\n');
        }
        if (touches.size() > shown) {
            sb.append("(").append(touches.size() - shown).append(" more rows omitted)\n");
        }
        return sb.toString();
    }

    private static String decisionError(long alertId, String message) {
        return "redirect:/alerts/" + alertId + "?error="
                + URLEncoder.encode(message, StandardCharsets.UTF_8);
    }
}