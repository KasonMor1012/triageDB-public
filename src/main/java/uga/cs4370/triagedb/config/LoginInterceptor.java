package uga.cs4370.triagedb.config;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import uga.cs4370.triagedb.controllers.AuthController;

/**
 * Sends anyone who is not logged in to /login, for every page except the
 * ones excluded in WebConfig (login, signup, CSS).
 */
@Component
public class LoginInterceptor implements HandlerInterceptor {

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response,
                             Object handler) throws IOException {
        HttpSession session = request.getSession(false);
        if (session != null && session.getAttribute(AuthController.ANALYST_ID) instanceof Long) {
            return true;
        }
        response.sendRedirect("/login");
        return false;
    }
}