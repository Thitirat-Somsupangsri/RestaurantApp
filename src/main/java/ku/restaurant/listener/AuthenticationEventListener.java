package ku.restaurant.listener;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import ku.restaurant.service.UserService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.authorization.event.AuthorizationDeniedEvent;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import org.springframework.security.core.userdetails.User;

import java.time.Instant;

@Component
public class AuthenticationEventListener {
    Logger logger =
            LoggerFactory.getLogger(AuthenticationEventListener.class);

    private UserService userService;

    @Autowired
    public AuthenticationEventListener(UserService userService) {
        this.userService = userService;
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        User user = (User) event.getAuthentication().getPrincipal();
        logger.info(user.getUsername() + " has successfully logged in at "
                + Instant.now() + " with roles " + user.getAuthorities());
    }

    // Log access control: who was denied and which roles they have
    @EventListener
    public void onDenied(AuthorizationDeniedEvent<?> event) {
        // Skip Spring's internal forward to /error
        if (event.getObject() instanceof HttpServletRequest request
                && request.getDispatcherType() == DispatcherType.ERROR)
            return;

        Authentication auth = event.getAuthentication().get();
        logger.warn("Access denied for " + auth.getName()
                + " with roles " + auth.getAuthorities());
    }

    @EventListener
    public void onFailure(AuthenticationFailureBadCredentialsEvent event) {
        String username = (String) event.getAuthentication().getPrincipal();

        if (userService.userExists(username))
            logger.warn("Failed login attempt [incorrect PASSWORD]");
        else
            logger.warn("Failed login attempt [incorrect USERNAME]");
    }
}
