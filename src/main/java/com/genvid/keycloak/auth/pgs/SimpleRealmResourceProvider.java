package com.genvid.keycloak.auth.pgs;

import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resource.RealmResourceProvider;

public class SimpleRealmResourceProvider implements RealmResourceProvider {

    private final KeycloakSession session;

    public SimpleRealmResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        KeycloakContext context = session.getContext();
        RealmModel realm = context.getRealm();
        System.out.println("PGS In ping");
        EventBuilder event = new EventBuilder(realm, session, context.getConnection());

        return new SimpleRealmResource(session, event);
    }

    @Override
    public void close() {

    }
}
