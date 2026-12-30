package uga.cs4370.triagedb.controllers;

import java.sql.SQLException;
import java.util.Arrays;
import java.util.OptionalLong;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

import uga.cs4370.triagedb.services.AnalystAuthService;

@Controller
public class AuthController {

    public static final String ANALYST_ID = "signedInAnalystId";
    public static final String DECISION_TOKEN = "decisionFormToken";
    private static final String FORM_TOKEN = "authFormToken";

    private final AnalystAuthService authService;

    public AuthController(AnalystAuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/signup")
    public ModelAndView signupPage(HttpSession session) {
        return page("signup_page", "Sign up", session, null);
    }

    @PostMapping("/signup")
    public ModelAndView signup(@RequestParam("fullName") String fullName,
                               @RequestParam("email") String email,
                               @RequestParam("password") String password,
                               @RequestParam("token") String token,
                               HttpSession session) throws SQLException {
        if (!validToken(session, token)) {
            return page("signup_page", "Sign up", session, "Please submit the form again.");
        }

        if (fullName.isBlank() || fullName.strip().length() > 100
                || email.strip().length() > 255
                || !email.strip().matches("[^\\s@]+@[^\\s@]+\\.[^\\s@]+")
                || password.length() < 12 || password.length() > 128) {
            return page("signup_page", "Sign up", session,
                    "Enter a name, a valid email, and a password of 12 to 128 characters.");
        }

        char[] passwordChars = password.toCharArray();
        try {
            if (!authService.register(fullName, email, passwordChars)) {
                return page("signup_page", "Sign up", session,
                        "An account with that email already exists.");
            }
            return new ModelAndView("redirect:/login");
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    @GetMapping("/login")
    public ModelAndView loginPage(HttpSession session) {
        return page("login_page", "Log in", session, null);
    }

    @PostMapping("/login")
    public ModelAndView login(@RequestParam("email") String email,
                              @RequestParam("password") String password,
                              @RequestParam("token") String token,
                              HttpServletRequest request,
                              HttpSession session) throws SQLException {
        if (!validToken(session, token)) {
            return page("login_page", "Log in", session, "Please submit the form again.");
        }

        if (email.strip().length() > 255 || password.length() > 128) {
            return page("login_page", "Log in", session, "Email or password is incorrect.");
        }

        char[] passwordChars = password.toCharArray();
        try {
            OptionalLong analystId = authService.authenticate(email, passwordChars);
            if (analystId.isEmpty()) {
                return page("login_page", "Log in", session, "Email or password is incorrect.");
            }

            request.changeSessionId();
            session.setAttribute(ANALYST_ID, analystId.getAsLong());
            session.setAttribute(DECISION_TOKEN, UUID.randomUUID().toString());
            session.removeAttribute(FORM_TOKEN);
            return new ModelAndView("redirect:/alerts");
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }

    @PostMapping("/logout")
    public String logout(@RequestParam(name = "token", required = false) String token,
                         HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session == null || !(session.getAttribute(ANALYST_ID) instanceof Long)) {
            return "redirect:/login";
        }
        if (token == null || !token.equals(session.getAttribute(DECISION_TOKEN))) {
            throw new org.springframework.web.server.ResponseStatusException(
                    org.springframework.http.HttpStatus.FORBIDDEN);
        }

        session.invalidate();
        return "redirect:/login";
    }

    private static boolean validToken(HttpSession session, String token) {
        return token.equals(session.getAttribute(FORM_TOKEN));
    }

    private static ModelAndView page(String view, String title, HttpSession session,
                                     String errorMessage) {
        String token = (String) session.getAttribute(FORM_TOKEN);
        if (token == null) {
            token = UUID.randomUUID().toString();
            session.setAttribute(FORM_TOKEN, token);
        }

        ModelAndView page = new ModelAndView(view);
        page.addObject("pageTitle", title);
        page.addObject("formToken", token);
        if (errorMessage != null) {
            page.addObject("errorMessage", errorMessage);
        }
        return page;
    }
}