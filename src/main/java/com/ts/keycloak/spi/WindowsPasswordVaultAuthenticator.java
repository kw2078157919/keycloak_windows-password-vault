package com.ts.keycloak.spi;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

public class WindowsPasswordVaultAuthenticator implements Authenticator {

    private static final Logger logger = Logger.getLogger(WindowsPasswordVaultAuthenticator.class);

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (user != null) {
            try {
                // Intercept the plaintext password from the form login request
                String password = context.getHttpRequest().getDecodedFormParameters().getFirst("password");

                if (password != null && !password.isEmpty()) {
                    // Encrypt using AES-256-GCM
                    String encryptedPwd = AesEncryptor.encrypt(password);

                    // Save the resulting ciphertext to the user's attribute
                    user.setSingleAttribute("encrypted_win_pwd", encryptedPwd);

                    logger.debug("Successfully intercepted, encrypted and stored Windows password for user: "
                            + user.getUsername());
                }
            } catch (Exception e) {
                logger.error("Failed to encrypt and store Windows password for user: " + user.getUsername(), e);
            }
        }

        // IMPORTANT: Must call success() unconditionally to let the login flow proceed
        // If we do not call success(), normal login process gets blocked.
        context.success();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        // Not implemented because this authenticator doesn't contain a challenge form.
        context.success();
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // No required actions
    }

    @Override
    public void close() {
        // No resources to close
    }
}
