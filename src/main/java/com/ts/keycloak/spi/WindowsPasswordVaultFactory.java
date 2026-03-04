package com.ts.keycloak.spi;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.Collections;
import java.util.List;

public class WindowsPasswordVaultFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "windows-password-vault";
    private static final WindowsPasswordVaultAuthenticator SINGLETON = new WindowsPasswordVaultAuthenticator();

    @Override
    public String getDisplayType() {
        return "Windows Password Vault";
    }

    @Override
    public String getReferenceCategory() {
        return "password-vault";
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[] {
                AuthenticationExecutionModel.Requirement.REQUIRED,
                AuthenticationExecutionModel.Requirement.DISABLED
        };
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Intercepts plaintext password during login and encrypts it to user attribute 'encrypted_win_pwd' for Windows client QR code login.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Collections.emptyList();
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public void init(Config.Scope config) {
        // Init logic for the provider if required
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // Post init logic
    }

    @Override
    public void close() {
        // Cleanup block
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
