/*
 * Copyright 2020-2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.security.credential.bundle;

import org.junit.jupiter.api.Test;
import se.swedenconnect.security.credential.KeyStoreCredential;
import se.swedenconnect.security.credential.KeyStoreCredentialTest;
import se.swedenconnect.security.credential.config.DefaultConfigurationResourceLoader;
import se.swedenconnect.security.credential.config.properties.CredentialBundlesConfigurationProperties;
import se.swedenconnect.security.credential.config.properties.PemCredentialConfigurationProperties;
import se.swedenconnect.security.credential.config.properties.StoreConfigurationProperties;
import se.swedenconnect.security.credential.config.properties.StoreCredentialConfigurationProperties;
import se.swedenconnect.security.credential.pkcs11.MockSunPkcs11Provider;
import se.swedenconnect.security.credential.pkcs11.Pkcs11ConfigurationException;
import se.swedenconnect.security.credential.pkcs11.Pkcs11CredentialTest;

import java.security.KeyStoreException;
import java.util.HashMap;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test cases for {@link ConfigurationCredentialBundleRegistrar}.
 *
 * @author Martin Lindström
 */
class ConfigurationCredentialBundleRegistrarTest {

  @Test
  void testRegister() {
    final CredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();

    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

    configuration.setKeystore(new HashMap<>());
    final StoreConfigurationProperties storeConf = new StoreConfigurationProperties();
    storeConf.setLocation("classpath:rsa1.jks");
    storeConf.setPassword("secret");
    storeConf.setType("JKS");
    configuration.getKeystore().put("ks", storeConf);

    configuration.setPem(new HashMap<>());
    final PemCredentialConfigurationProperties pemConf = new PemCredentialConfigurationProperties();
    pemConf.setPrivateKey("classpath:rsa1.pkcs8.key");
    pemConf.setCertificates("classpath:rsa1.crt");
    configuration.getPem().put("pemcred", pemConf);

    configuration.setJks(new HashMap<>());
    final StoreCredentialConfigurationProperties jksConf = new StoreCredentialConfigurationProperties();
    jksConf.setStoreReference("ks");
    jksConf.setKey(new StoreCredentialConfigurationProperties.KeyConfigurationProperties());
    jksConf.getKey().setAlias("test");
    jksConf.getKey().setKeyPassword("secret");
    configuration.getJks().put("jkscred", jksConf);

    final ConfigurationCredentialBundleRegistrar registrar =
        new ConfigurationCredentialBundleRegistrar(configuration, new DefaultConfigurationResourceLoader());

    registrar.register(registry);

    final CredentialBundles bundles = (CredentialBundles) registry;

    assertNotNull(bundles.getCredential("pemcred"));
    assertThrows(NoSuchCredentialException.class, () -> bundles.getCredential("pemcred2"));
    assertNotNull(bundles.getCredentialProvider().apply("pemcred"));
    assertNull(bundles.getCredentialProvider().apply("pemcred2"));

    assertNotNull(bundles.getCredential("jkscred"));

    assertNotNull(bundles.getKeyStore("ks"));
    assertThrows(NoSuchKeyStoreException.class, () -> bundles.getKeyStore("ks2"));
    assertNotNull(bundles.getKeyStoreProvider().apply("ks"));
    assertNull(bundles.getKeyStoreProvider().apply("ks2"));
  }

  @Test
  void testDestroyDoesNotAffectOtherCredentialsOnSamePkcs11KeyStore() throws Exception {
    KeyStoreCredentialTest.initPkcs11Mock();
    try {
      final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

      configuration.setKeystore(new HashMap<>());
      final StoreConfigurationProperties storeConf = new StoreConfigurationProperties();
      storeConf.setType("PKCS11");
      storeConf.setProvider(MockSunPkcs11Provider.PROVIDER_BASE_NAME);
      storeConf.setPassword("secret");
      storeConf.setPkcs11(new StoreConfigurationProperties.Pkcs11ConfigurationProperties());
      storeConf.getPkcs11().setConfigurationFile(Pkcs11CredentialTest.getAbsolutePath("cfg1.txt"));
      configuration.getKeystore().put("p11", storeConf);

      configuration.setJks(new HashMap<>());
      for (final String id : List.of("cred1", "cred2")) {
        final StoreCredentialConfigurationProperties jksConf = new StoreCredentialConfigurationProperties();
        jksConf.setStoreReference("p11");
        jksConf.setKey(new StoreCredentialConfigurationProperties.KeyConfigurationProperties());
        jksConf.getKey().setAlias("test");
        jksConf.getKey().setKeyPassword("secret");
        configuration.getJks().put(id, jksConf);
      }

      final CredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();
      new ConfigurationCredentialBundleRegistrar(configuration, new DefaultConfigurationResourceLoader())
          .register(registry);

      final KeyStoreCredential cred1 = (KeyStoreCredential) ((CredentialBundles) registry).getCredential("cred1");
      final KeyStoreCredential cred2 = (KeyStoreCredential) ((CredentialBundles) registry).getCredential("cred2");

      cred1.destroy();

      // The reloader of cred2 must still hold the PIN ...
      assertDoesNotThrow(cred2::reload);
    }
    finally {
      KeyStoreCredentialTest.cleanupPkcs11Mock();
    }
  }

  @Test
  void testRegisterFailedKeyStore() {
    final CredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();

    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

    configuration.setKeystore(new HashMap<>());
    final StoreConfigurationProperties storeConf = new StoreConfigurationProperties();
    storeConf.setLocation("classpath:rsa1.jks");
    storeConf.setPassword("bad");
    configuration.getKeystore().put("ks", storeConf);

    final IllegalArgumentException ex =
        assertThrows(IllegalArgumentException.class, () -> ConfigurationCredentialBundleRegistrar.loadConfiguration(
            configuration, null, registry));
    assertTrue(ex.getCause() instanceof KeyStoreException);
  }

  @Test
  void testRegisterFailedPem() {
    final CredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();

    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

    configuration.setPem(new HashMap<>());
    final PemCredentialConfigurationProperties pemConf = new PemCredentialConfigurationProperties();
    pemConf.setCertificates("classpath:rsa1.crt");
    pemConf.setPrivateKey("classpath:rsa1.pkcs8.enc.key");
    pemConf.setKeyPassword("bad");
    configuration.getPem().put("pemcred", pemConf);

    assertThrows(IllegalArgumentException.class, () -> ConfigurationCredentialBundleRegistrar.loadConfiguration(
        configuration, new DefaultConfigurationResourceLoader(), registry));
  }

  @Test
  void testRegisterFailedJks() {
    final CredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();

    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

    configuration.setJks(new HashMap<>());
    final StoreCredentialConfigurationProperties jksConf = new StoreCredentialConfigurationProperties();
    jksConf.setStore(new StoreConfigurationProperties());
    jksConf.getStore().setLocation("classpath:rsa1.jks");
    jksConf.getStore().setPassword("bad");
    jksConf.setKey(new StoreCredentialConfigurationProperties.KeyConfigurationProperties());
    jksConf.getKey().setAlias("test");
    jksConf.getKey().setKeyPassword("secret");
    configuration.getJks().put("jkscred", jksConf);

    assertThrows(IllegalArgumentException.class, () -> ConfigurationCredentialBundleRegistrar.loadConfiguration(
        configuration, new DefaultConfigurationResourceLoader(), registry));
  }

  @Test
  void testRegisterKeyStoreUnknownProvider() {
    // Key store with an unknown provider ...
    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();
    configuration.setKeystore(new HashMap<>());
    configuration.getKeystore().put("ks", pkcs11Store());
    assertRegisterFails(configuration, "'ks'", Pkcs11ConfigurationException.class);
  }

  @Test
  void testRegisterKeyStoreNoPassword() {
    // Key store without a password ...
    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();
    configuration.setKeystore(new HashMap<>());
    final StoreConfigurationProperties noPassword = new StoreConfigurationProperties();
    noPassword.setLocation("classpath:rsa1.jks");
    configuration.getKeystore().put("ks", noPassword);
    assertRegisterFails(configuration, "'ks'", IllegalArgumentException.class);
  }

  @Test
  void testRegisterPemNoPrivateKey() {
    // PEM credential without a private key ...
    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();
    configuration.setPem(new HashMap<>());
    final PemCredentialConfigurationProperties pemConf = new PemCredentialConfigurationProperties();
    pemConf.setCertificates("classpath:rsa1.crt");
    configuration.getPem().put("pemcred", pemConf);
    assertRegisterFails(configuration, "'pemcred'", IllegalArgumentException.class);
  }

  @Test
  void testRegisterJksUnknownStoreReference() {
    // JKS credential referring to a key store that does not exist ...
    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();
    configuration.setJks(new HashMap<>());
    final StoreCredentialConfigurationProperties refConf = new StoreCredentialConfigurationProperties();
    refConf.setStoreReference("nope");
    refConf.setKey(new StoreCredentialConfigurationProperties.KeyConfigurationProperties());
    refConf.getKey().setAlias("test");
    refConf.getKey().setKeyPassword("secret");
    configuration.getJks().put("jkscred", refConf);
    assertRegisterFails(configuration, "'jkscred'", NoSuchKeyStoreException.class);
  }

  @Test
  void testRegisterJksInlineStoreUnknownProvider() {
    // JKS credential with an inline key store with an unknown provider ...
    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();
    configuration.setJks(new HashMap<>());
    final StoreCredentialConfigurationProperties inlineConf = new StoreCredentialConfigurationProperties();
    inlineConf.setStore(pkcs11Store());
    inlineConf.setKey(new StoreCredentialConfigurationProperties.KeyConfigurationProperties());
    inlineConf.getKey().setAlias("test");
    inlineConf.getKey().setKeyPassword("secret");
    configuration.getJks().put("jkscred", inlineConf);
    assertRegisterFails(configuration, "'jkscred'", Pkcs11ConfigurationException.class);
  }

  @Test
  void testRegisterJksNoKeyPassword() {
    // JKS credential without a key password, using a store reference ...
    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();
    configuration.setKeystore(new HashMap<>());
    final StoreConfigurationProperties jksStore = new StoreConfigurationProperties();
    jksStore.setLocation("classpath:rsa1.jks");
    jksStore.setPassword("secret");
    jksStore.setType("JKS");
    configuration.getKeystore().put("ks", jksStore);
    configuration.setJks(new HashMap<>());
    final StoreCredentialConfigurationProperties noKeyPassword = new StoreCredentialConfigurationProperties();
    noKeyPassword.setStoreReference("ks");
    noKeyPassword.setKey(new StoreCredentialConfigurationProperties.KeyConfigurationProperties());
    noKeyPassword.getKey().setAlias("test");
    configuration.getJks().put("jkscred", noKeyPassword);
    assertRegisterFails(configuration, "'jkscred'", IllegalArgumentException.class);
  
  }

  private static StoreConfigurationProperties pkcs11Store() {
    final StoreConfigurationProperties store = new StoreConfigurationProperties();
    store.setType("PKCS11");
    store.setProvider("NoSuchProvider");
    store.setPassword("secret");
    store.setPkcs11(new StoreConfigurationProperties.Pkcs11ConfigurationProperties());
    store.getPkcs11().setConfigurationFile(Pkcs11CredentialTest.getAbsolutePath("cfg1.txt"));
    return store;
  }

  private static void assertRegisterFails(final CredentialBundlesConfigurationProperties configuration,
      final String entry, final Class<? extends Exception> cause) {
    final IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
        () -> ConfigurationCredentialBundleRegistrar.loadConfiguration(
            configuration, new DefaultConfigurationResourceLoader(), new DefaultCredentialBundleRegistry()));
    assertTrue(ex.getMessage().contains(entry), ex.getMessage());
    assertTrue(cause.isInstance(ex.getCause()), String.valueOf(ex.getCause()));
  }

  @Test
  void testRegisterEmpty() {
    final CredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();
    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

    ConfigurationCredentialBundleRegistrar.loadConfiguration(
        configuration, new DefaultConfigurationResourceLoader(), registry);

    final CredentialBundles bundles = (CredentialBundles) registry;

    final NoSuchCredentialException ex = assertThrows(NoSuchCredentialException.class, () -> bundles.getCredential("test"));
    assertEquals("test", ex.getCredentialId());
    final NoSuchKeyStoreException ex2 = assertThrows(NoSuchKeyStoreException.class, () -> bundles.getKeyStore("test"));
    assertEquals("test", ex2.getKeyStoreId());
  }

  @Test
  void testDuplicateRegistrationKeyStore() {
    final DefaultCredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();

    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

    configuration.setKeystore(new HashMap<>());
    final StoreConfigurationProperties storeConf = new StoreConfigurationProperties();
    storeConf.setLocation("classpath:rsa1.jks");
    storeConf.setPassword("secret");
    storeConf.setType("JKS");
    configuration.getKeystore().put("ks", storeConf);

    final ConfigurationCredentialBundleRegistrar registrar =
        new ConfigurationCredentialBundleRegistrar(configuration, new DefaultConfigurationResourceLoader());

    registrar.register(registry);

    final IllegalArgumentException ex =
        assertThrows(IllegalArgumentException.class, () ->
            registry.registerKeyStore("ks", ((CredentialBundles) registry).getKeyStore("ks")));
    assertEquals("A key store for 'ks' has already been registered", ex.getMessage());
  }

  @Test
  void testDuplicateRegistrationCredential() {
    final DefaultCredentialBundleRegistry registry = new DefaultCredentialBundleRegistry();

    final CredentialBundlesConfigurationProperties configuration = new CredentialBundlesConfigurationProperties();

    configuration.setPem(new HashMap<>());
    final PemCredentialConfigurationProperties pemConf = new PemCredentialConfigurationProperties();
    pemConf.setPrivateKey("classpath:rsa1.pkcs8.key");
    pemConf.setCertificates("classpath:rsa1.crt");
    configuration.getPem().put("pemcred", pemConf);

    final ConfigurationCredentialBundleRegistrar registrar =
        new ConfigurationCredentialBundleRegistrar(configuration, new DefaultConfigurationResourceLoader());

    registrar.register(registry);

    final IllegalArgumentException ex =
        assertThrows(IllegalArgumentException.class, () ->
            registry.registerCredential("pemcred", ((CredentialBundles) registry).getCredential("pemcred")));
    assertEquals("A credential for 'pemcred' has already been registered", ex.getMessage());
  }

}
