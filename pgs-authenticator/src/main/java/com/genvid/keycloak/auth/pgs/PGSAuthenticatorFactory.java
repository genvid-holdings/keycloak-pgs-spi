package com.genvid.keycloak.auth.pgs;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class PGSAuthenticatorFactory implements AuthenticatorFactory {

    private static final String PROVIDER_ID = "pgs_authenticator";
    private DynamoDBRequestSender dynamoDBRequestSender;

    @Override
    public String getDisplayType() {
        return "PGS";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    public static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED
    };

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "PGS authenticator. Validates that the user is authenticated with PGS";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return null;
    }

    @Override
    public void close() {
        // NOOP
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new PGSAuthenticator(session, dynamoDBRequestSender);
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        System.out.println("PGSAuth postInit entered");

        dynamoDBRequestSender = new DynamoDBRequestSender("PGSAuthenticator", 8);
        dynamoDBRequestSender.start();
        System.out.println("PGSAuth postInit entered");

    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
