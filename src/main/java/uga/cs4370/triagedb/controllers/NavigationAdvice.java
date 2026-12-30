package uga.cs4370.triagedb.controllers;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

@ControllerAdvice
public class NavigationAdvice {

    @ModelAttribute("logoutToken")
    public Object logoutToken(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null
                && session.getAttribute(AuthController.ANALYST_ID) instanceof Long
                && session.getAttribute(AuthController.DECISION_TOKEN) instanceof String token) {
            return token;
        }
        return false;
    }
}