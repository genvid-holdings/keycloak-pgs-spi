
package com.genvid.keycloak.events.nameNullifier;

import org.jboss.logging.Logger;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerTransaction;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.storage.DatastoreProvider;

public class NameNullifier implements EventListenerProvider {

  private final KeycloakSession session;

  private static final Logger LOG = Logger.getLogger(NameNullifier.class);

  public NameNullifier(KeycloakSession session) {
    this.session = session;
  }

  @Override
  public void onEvent(Event event) {
    RealmModel realm = this.session.getContext().getRealm();

    if (event.getType() == EventType.REGISTER || event.getType() == EventType.LOGIN) {
      LOG.info("REGISTER event received");
      handleRegisterEvent(event, realm);
      return;
    }
  }

  private void handleRegisterEvent(Event event, RealmModel realm) {
    DatastoreProvider p = ((DatastoreProvider) this.session.getProvider(DatastoreProvider.class));
    UserModel user = p.users().getUserById(realm, event.getUserId());
    if (user == null) {
      LOG.errorf("Could not find a newly created user %s", event.getUserId());
      return;
    }

    if (isFirstNameSet(user)) {
        LOG.infof("Set first name for user %s on event %s", user.getId(), event.getType());
        user.setFirstName("");        
    }

    if (isLastNameSet(user)) {
      LOG.infof("Set last name for user %s on event %s", user.getId(), event.getType());
      user.setLastName("");
    }
  }

  private Boolean isLastNameSet(UserModel user) {
    return (user.getLastName() != null && !user.getLastName().isEmpty());
  }

  private Boolean isFirstNameSet(UserModel user) {
    return (user.getFirstName() != null && !user.getFirstName().isEmpty());
  }

  public void onEvent(AdminEvent event, boolean includeRepresentation) {
    // NOOP
  }

  @Override
  public void close() {
    // NOOP
  }
}
