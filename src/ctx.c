/*
 *   stunnel       TLS offloading and load-balancing proxy
 *   Copyright (C) 1998-2026 Michal Trojnara <Michal.Trojnara@stunnel.org>
 *
 *   This program is free software; you can redistribute it and/or modify it
 *   under the terms of the GNU General Public License as published by the
 *   Free Software Foundation; either version 2 of the License, or (at your
 *   option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 *   See the GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License along
 *   with this program; if not, see <http://www.gnu.org/licenses>.
 *
 *   Linking stunnel statically or dynamically with other modules is making
 *   a combined work based on stunnel. Thus, the terms and conditions of
 *   the GNU General Public License cover the whole combination.
 *
 *   In addition, as a special exception, the copyright holder of stunnel
 *   gives you permission to combine stunnel with free software programs or
 *   libraries that are released under the GNU LGPL and with code included
 *   in the standard release of OpenSSL under the OpenSSL License (or
 *   modified versions of such code, with unchanged license). You may copy
 *   and distribute such a system following the terms of the GNU GPL for
 *   stunnel and the licenses of the other code concerned.
 *
 *   Note that people who make modified versions of stunnel are not obligated
 *   to grant this special exception for their modified versions; it is their
 *   choice whether to do so. The GNU General Public License gives permission
 *   to release a modified version without this exception; this exception
 *   also makes it possible to release a modified version which carries
 *   forward this exception.
 */

#include "prototypes.h"

#define MAX_ERRORS 10
#define MAX_ERROR_LEN 256

#if defined(__GNUC__) && defined(USE_WIN32)
#pragma GCC diagnostic ignored "-Wformat"
#endif /* defined(__GNUC__) && defined(USE_WIN32) */

SERVICE_OPTIONS *current_section=NULL;

#if OPENSSL_VERSION_NUMBER<0x10101000L || defined(LIBRESSL_VERSION_NUMBER)
/* try an empty passphrase first */
NOEXPORT char cached_passwd[PEM_BUFSIZE]="";
NOEXPORT int cached_len=0;
#endif /* OpenSSL older than 1.1.1 */
typedef struct {
    const char *password;
    const char *prompt_info;
} PW_CB_DATA;

#if !defined(OPENSSL_NO_ENGINE) || (OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER))
UI_METHOD *ui_stunnel=NULL;
#endif /* !defined(OPENSSL_NO_ENGINE) || OPENSSL_VERSION_NUMBER>=0x10101000L */

#ifndef OPENSSL_NO_DH
DH *dh_params=NULL;
int dh_temp_params=0;
#endif /* OPENSSL_NO_DH */

/**************************************** prototypes */

/* SNI */
#ifndef OPENSSL_NO_TLSEXT
#ifdef USE_EARLY_SNI
NOEXPORT int client_hello_cb(SSL *ssl, int *ad, void *arg);
NOEXPORT int client_hello_name(SSL *ssl, char *name);
NOEXPORT int sni_bind_session(CLI *c);
#endif
NOEXPORT int servername_cb(SSL *ssl, int *ad, void *arg);
NOEXPORT int sni_route(CLI *c, const char *name);
NOEXPORT int matches_wildcard(const char *servername, const char *pattern);
#endif

/* DH/ECDH */
#ifndef OPENSSL_NO_DH
NOEXPORT int dh_init(SERVICE_OPTIONS *section);
#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
NOEXPORT DH *dh_load_from_store(const char *uri);
#else /* OpenSSL 1.1.1 or later */
NOEXPORT DH *dh_read(char *cert);
#endif /* OpenSSL 1.1.1 or later */
#endif /* OPENSSL_NO_DH */
#ifndef OPENSSL_NO_ECDH
NOEXPORT int ecdh_init(SERVICE_OPTIONS *section);
#endif /* USE_ECDH */

/* configuration commands */
NOEXPORT int conf_init(SERVICE_OPTIONS *section);

/* authentication */
NOEXPORT int auth_init(SERVICE_OPTIONS *section);
#ifndef OPENSSL_NO_PSK
NOEXPORT unsigned psk_client_callback(SSL *ssl, const char *hint,
    char *identity, unsigned max_identity_len, unsigned char *psk,
    unsigned max_psk_len);
NOEXPORT unsigned psk_server_callback(SSL *ssl, const char *identity,
    unsigned char *psk, unsigned max_psk_len);
#endif /* !defined(OPENSSL_NO_PSK) */

#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
NOEXPORT int load_objects(SERVICE_OPTIONS *section,
    int *cert_needed, int *key_needed);
NOEXPORT int load_objects_from_store(SSL_CTX *ctx, const char *uri,
    int *cert_needed, int *key_needed);
#else /* OpenSSL 1.1.1 or later */
NOEXPORT int load_cert_file(SERVICE_OPTIONS *section, const char *file,
    int *cert_needed);
NOEXPORT int load_key_file(SERVICE_OPTIONS *section, const char *file,
    int *key_needed);
NOEXPORT int pkcs12_extension(const char *filename);
NOEXPORT int load_pkcs12_file(SERVICE_OPTIONS *section, const char *file,
    int *cert_needed, int *key_needed);
NOEXPORT int cache_passwd_get_cb(char *buf, int size, int rwflag,
    void *userdata);
NOEXPORT int cache_passwd_set_cb(char *buf, int size, int rwflag,
    void *userdata);
NOEXPORT void set_prompt(const char *name);
#endif /* OpenSSL 1.1.1 or later */

#ifndef OPENSSL_NO_ENGINE
NOEXPORT int load_cert_engine(SERVICE_OPTIONS *section, const char *file,
    int *cert_needed);
NOEXPORT int load_key_engine(SERVICE_OPTIONS *section, const char *file,
    int *key_needed);
#endif

NOEXPORT int ui_retry(void);

/* session tickets */
#if OPENSSL_VERSION_NUMBER >= 0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
NOEXPORT int generate_session_ticket_cb(SSL *ssl, void *arg);
NOEXPORT int decrypt_session_ticket_cb(SSL *ssl, SSL_SESSION *sess,
    const unsigned char *keyname, size_t keyname_len,
    SSL_TICKET_STATUS status, void *arg);
#endif /* OpenSSL 1.1.1 or later */

#if OPENSSL_VERSION_NUMBER>=0x10000000L
NOEXPORT int ssl_tlsext_ticket_key_cb(SSL *ssl, unsigned char *key_name,
    unsigned char *iv, EVP_CIPHER_CTX *ctx, HMAC_CTX *hctx, int enc);
#endif /* OpenSSL 1.0.0 or later */

/* session callbacks */
NOEXPORT int sess_new_cb(SSL *ssl, SSL_SESSION *sess);
NOEXPORT void new_chain(CLI *c);
NOEXPORT void session_cache_save(CLI *c, SSL_SESSION *sess);
#if OPENSSL_VERSION_NUMBER<0x10101000L
NOEXPORT SSL_SESSION *SSL_SESSION_dup(SSL_SESSION *src);
#endif
NOEXPORT SSL_SESSION *sess_get_cb(SSL *ssl,
#if OPENSSL_VERSION_NUMBER>=0x10100000L || defined(LIBRESSL_VERSION_NUMBER)
    const
#endif
    unsigned char *key, int key_len, int *do_copy);
NOEXPORT void sess_remove_cb(SSL_CTX *ctx, SSL_SESSION *sess);

/* sessiond interface */
NOEXPORT int cache_sessiond_set(SSL_SESSION *sess, SOCKADDR_UNION *addr);
NOEXPORT void cache_new(SOCKADDR_UNION *addr, SSL_SESSION *sess);
NOEXPORT SSL_SESSION *cache_get(SOCKADDR_UNION *addr,
    const unsigned char *key, int key_len);
NOEXPORT void cache_remove(SSL_SESSION *sess);
NOEXPORT void cache_transfer(SOCKADDR_UNION *addr, const u_char type,
    const long timeout, const u_char *key, const size_t key_len,
    const u_char *val, const size_t val_len,
    unsigned char **ret, size_t *ret_len);

/* info callbacks */
NOEXPORT void info_callback(const SSL *ssl, int where, int ret);

#ifndef OPENSSL_NO_TLS1_3
NOEXPORT char *compare_cipher_lists(STACK_OF(SSL_CIPHER) *list1,
    STACK_OF(SSL_CIPHER) *list2);
NOEXPORT char *get_tls13_cipher_list(STACK_OF(SSL_CIPHER) *list);
#endif /* TLS 1.3 */

/**************************************** global initialization and cleanup */

#if !defined(OPENSSL_NO_ENGINE) || (OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER))

NOEXPORT void clear_cached_password(PW_CB_DATA *cb_data) {
    /* The const-qualified API field owns this mutable allocated buffer. */
    /* cppcheck-suppress misra-c2012-11.8 */
    char *previous=(char *)cb_data->password;

    cb_data->password=NULL;
    if(previous) {
        OPENSSL_cleanse(previous, strlen(previous));
        str_free(previous);
    }
}

#if OPENSSL_VERSION_NUMBER>=0x10000000L && !defined(LIBRESSL_VERSION_NUMBER)
NOEXPORT char *ui_prompt_constructor(UI *ui,
        const char *phrase_desc, const char *object_name) {
    PW_CB_DATA *cb_data=UI_get0_user_data(ui);

    if(!phrase_desc) {
        if(cb_data->prompt_info && is_prefix(cb_data->prompt_info, "pkcs11:"))
            phrase_desc="PIN";
        else
            phrase_desc="passphrase";
    }
    if(!object_name && cb_data)
        object_name=cb_data->prompt_info;
    return UI_construct_prompt(NULL, phrase_desc, object_name);
}
#endif /* OPENSSL_VERSION_NUMBER>=0x10000000L */

NOEXPORT int ui_caching_reader(UI *ui, UI_STRING *uis) {
    PW_CB_DATA *cb_data=UI_get0_user_data(ui);
    int (*reader)(UI *ui, UI_STRING *uis);

    /* NOTE: NULL cb_data value indicates a password that is not supposed
     * to be cached, such as a CKA_ALWAYS_AUTHENTICATE PIN in PKCS#11 */

    /* return the cached password if available */
    if(cb_data && cb_data->password) {
        /* Set user_data password */
        if(UI_set_result(ui, uis, cb_data->password) < 0)
            s_log(LOG_DEBUG, "Failed to set the cached password");
        else
            return 1; /* OK */
    }

    reader=ui_get_reader();
    if(reader) { /* invoke the UI if available */
        const char *result;

        if(!reader(ui, uis))
            return 0; /* FAILED */
        result=UI_get0_result_string(uis);

        /* cache a non-empty result if storage is available */
        if(result && *result && cb_data) {
            clear_cached_password(cb_data);
            cb_data->password=str_dup(result);
            s_log(LOG_DEBUG, "Password cached");
        }
    } else { /* default to the empty password if we've got nothing better */
        s_log(LOG_DEBUG, "No reader available, using empty password");
        if(UI_set_result(ui, uis, "") < 0) {
            s_log(LOG_DEBUG, "Failed to set empty password");
            return 0; /* FAILED */
        }
    }

    return 1; /* OK */
}

#endif /* !defined(OPENSSL_NO_ENGINE) || OPENSSL_VERSION_NUMBER>=0x10101000L */

int ctx_init(void) {
#ifndef OPENSSL_NO_DH
    dh_params=get_dh2048();
    if(!dh_params) {
        s_log(LOG_ERR, "Failed to get default DH parameters");
        return 1; /* FAILED */
    }
#endif /* OPENSSL_NO_DH */
#if !defined(OPENSSL_NO_ENGINE) || (OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER))
    int ui_result;

    ui_stunnel=UI_create_method("stunnel UI");
    if(!ui_stunnel) {
        ssl_error(NULL, "UI_create_method");
        return 1; /* FAILED */
    }
#if OPENSSL_VERSION_NUMBER>=0x10000000L && !defined(LIBRESSL_VERSION_NUMBER)
    ui_result=UI_method_set_prompt_constructor(ui_stunnel,
        ui_prompt_constructor);
    if(ui_result<0) {
        ssl_error(NULL, "UI_method_set_prompt_constructor");
        return 1; /* FAILED */
    }
#endif /* OPENSSL_VERSION_NUMBER>=0x10000000L */
    ui_result=UI_method_set_opener(ui_stunnel, ui_get_opener());
    if(ui_result<0) {
        ssl_error(NULL, "UI_method_set_opener");
        return 1; /* FAILED */
    }
    ui_result=UI_method_set_writer(ui_stunnel, ui_get_writer());
    if(ui_result<0) {
        ssl_error(NULL, "UI_method_set_writer");
        return 1; /* FAILED */
    }
    ui_result=UI_method_set_reader(ui_stunnel, ui_caching_reader);
    if(ui_result<0) {
        ssl_error(NULL, "UI_method_set_reader");
        return 1; /* FAILED */
    }
    ui_result=UI_method_set_closer(ui_stunnel, ui_get_closer());
    if(ui_result<0) {
        ssl_error(NULL, "UI_method_set_closer");
        return 1; /* FAILED */
    }
#endif /* !defined(OPENSSL_NO_ENGINE) || OPENSSL_VERSION_NUMBER>=0x10101000L */
    return 0; /* SUCCESS */
}

void ctx_cleanup(void) {
#ifndef OPENSSL_NO_DH
    DH_free(dh_params);
#endif
#if !defined(OPENSSL_NO_ENGINE) || (OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER))
    UI_destroy_method(ui_stunnel);
#endif
}

/**************************************** initialize section->ctx */

#if OPENSSL_VERSION_NUMBER>=0x10100000L && !defined(LIBRESSL_VERSION_NUMBER)
typedef long unsigned SSL_OPTIONS_TYPE;
#else
typedef long SSL_OPTIONS_TYPE;
#endif

#ifdef USE_DTLS
/* serialize the address family, port, and address for DTLS cookies */
NOEXPORT int dtls_cookie_sockaddr(const SOCKADDR_UNION *peer,
        u_char *peer_data, size_t *peer_len) {
    const void *address;
    u_short family=(u_short)peer->sa.sa_family, port;
    size_t address_len, header_len=sizeof family+sizeof port;

    switch(family) {
        case AF_INET:
            address=&peer->in.sin_addr;
            address_len=sizeof peer->in.sin_addr;
            port=peer->in.sin_port;
            break;
#ifdef USE_IPV6
        case AF_INET6:
            address=&peer->in6.sin6_addr;
            address_len=sizeof peer->in6.sin6_addr;
            port=peer->in6.sin6_port;
            break;
#endif
        default:
            s_log(LOG_ERR, "DTLS cookie: unsupported address family: %d",
                family);
            return 0;
    }
    /* Serialize the peer identity into OpenSSL's byte-oriented cookie. */
    /* cppcheck-suppress misra-c2012-21.15 */
    (void)memcpy(peer_data, &family, sizeof family);
    /* cppcheck-suppress misra-c2012-21.15 */
    (void)memcpy(peer_data+sizeof family, &port, sizeof port);
    /* cppcheck-suppress misra-c2012-21.15 */
    (void)memcpy(peer_data+header_len, address, address_len);
    *peer_len=header_len+address_len;
    return 1;
}

/* serialize the current datagram peer for the DTLS cookie callbacks */
NOEXPORT int dtls_cookie_peer(SSL *ssl,
        u_char *peer_data, size_t *peer_len) {
    CLI *c=SSL_get_ex_data(ssl, index_ssl_cli);
    BIO *bio;
    SOCKADDR_UNION peer;
#if OPENSSL_VERSION_NUMBER>=0x10100000L && !defined(LIBRESSL_VERSION_NUMBER)
    BIO_ADDR *bio_peer;
#endif

    if(!c) {
        s_log(LOG_ERR, "DTLS cookie: CLI not found");
        return 0;
    }
    bio=SSL_get_rbio(ssl);
#if OPENSSL_VERSION_NUMBER>=0x10100000L && !defined(LIBRESSL_VERSION_NUMBER)
    if(bio) {
        bio_peer=BIO_ADDR_new();
        if(!bio_peer) {
            s_log(LOG_ERR, "DTLS cookie: BIO_ADDR_new() failed");
            return 0;
        }
        if(BIO_dgram_get_peer(bio, bio_peer)>0) {
            if(bio_addr_to_sockaddr(bio_peer, &peer)) {
                s_log(LOG_ERR, "DTLS cookie: invalid peer address");
                BIO_ADDR_free(bio_peer);
                return 0;
            }
            BIO_ADDR_free(bio_peer);
            return dtls_cookie_sockaddr(&peer, peer_data, peer_len);
        }
        BIO_ADDR_free(bio_peer);
    }
#else
    if(bio) {
        memset(&peer, 0, sizeof peer);
        if(BIO_dgram_get_peer(bio, &peer)>0)
            return dtls_cookie_sockaddr(&peer, peer_data, peer_len);
    }
#endif
    /* A memory BIO used to preload ClientHello fragments has no peer
     * metadata.  DTLSv1_listen() already saved the accepted peer in c. */
    if(c->ssl==ssl)
        return dtls_cookie_sockaddr(&c->peer_addr, peer_data, peer_len);
    s_log(LOG_ERR, "DTLS cookie: peer address not found");
    return 0;
}

/* compute an HMAC-SHA256 cookie bound to the current client endpoint */
NOEXPORT int dtls_cookie_compute(SSL *ssl,
        u_char *out, unsigned int *out_len) {
    CLI *c=SSL_get_ex_data(ssl, index_ssl_cli);
    u_char endpoint[sizeof(SOCKADDR_UNION)];
    size_t endpoint_len;

    if(!c) {
        s_log(LOG_ERR, "DTLS cookie: CLI not found");
        return 0;
    }
    if(!dtls_cookie_peer(ssl, endpoint, &endpoint_len))
        return 0;
    *out_len=SHA256_DIGEST_LENGTH;
    if(!HMAC(EVP_sha256(),
            c->opt->dtls_cookie_secret, (int)sizeof c->opt->dtls_cookie_secret,
            endpoint, endpoint_len, out, out_len)) {
        s_log(LOG_ERR, "DTLS cookie: HMAC() failed");
        return 0;
    }
    return 1;
}

/* verify DTLS cookie against per-section secret */
NOEXPORT int dtls_verify_cookie(SSL *ssl,
#if OPENSSL_VERSION_NUMBER>=0x10100000L
        const u_char *cookie,
#else
        u_char *cookie,
#endif
        unsigned int cookie_len) {
    u_char expected[SHA256_DIGEST_LENGTH];
    unsigned int expected_len;

    if(!dtls_cookie_compute(ssl, expected, &expected_len))
        return 0;
    if(expected_len!=cookie_len)
        return 0;
    return safe_memcmp(expected, cookie, cookie_len)==0;
}
#endif /* USE_DTLS */

int context_init(SERVICE_OPTIONS *section) { /* init TLS context */
    s_log(LOG_DEBUG, "Initializing context [%s]", section->servname);

#ifndef USE_DTLS
    if(socket_type_is_datagram(section->sock_type)) {
        s_log(LOG_ERR, "DTLS is not supported by this OpenSSL build");
        return 1; /* FAILED */
    }
#endif /* !defined(USE_DTLS) */

    /* create a new TLS/DTLS context */
#if OPENSSL_VERSION_NUMBER>=0x30000000L
#ifdef USE_DTLS
    if(socket_type_is_datagram(section->sock_type))
        section->ctx=SSL_CTX_new_ex(NULL,
            EVP_default_properties_is_fips_enabled(NULL) ?
                "fips=yes" : "provider!=fips",
            section->option.client ?
                DTLS_client_method() : DTLS_server_method());
    else
#endif /* USE_DTLS */
        section->ctx=SSL_CTX_new_ex(NULL,
            EVP_default_properties_is_fips_enabled(NULL) ?
                "fips=yes" : "provider!=fips",
            section->option.client ?
                TLS_client_method() : TLS_server_method());
#elif OPENSSL_VERSION_NUMBER>=0x10100000L
#ifdef USE_DTLS
    if(socket_type_is_datagram(section->sock_type))
        section->ctx=SSL_CTX_new(section->option.client ?
            DTLS_client_method() : DTLS_server_method());
    else
#endif /* USE_DTLS */
        section->ctx=SSL_CTX_new(section->option.client ?
            TLS_client_method() : TLS_server_method());
#else
#ifdef USE_DTLS
    if(socket_type_is_datagram(section->sock_type))
#if OPENSSL_VERSION_NUMBER>=0x10002000L
        section->ctx=SSL_CTX_new(section->option.client ?
            DTLS_client_method() : DTLS_server_method());
#else
        section->ctx=SSL_CTX_new(section->option.client ?
            DTLSv1_client_method() : DTLSv1_server_method());
#endif /* OPENSSL_VERSION_NUMBER>=0x10002000L */
    else
#endif /* USE_DTLS */
        section->ctx=SSL_CTX_new(section->option.client ?
            section->client_method : section->server_method);

#endif
    if(!section->ctx) {
        ssl_error(NULL, "SSL_CTX_new");
        return 1; /* FAILED */
    }

#ifdef USE_DTLS
    /* DTLS server: generate per-section cookie secret
     * and register cookie callbacks */
    if(socket_type_is_datagram(section->sock_type) &&
            !section->option.client) {
#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
        if(!RAND_priv_bytes(section->dtls_cookie_secret,
#else /* OPENSSL_VERSION_NUMBER>=0x10101000L */
        if(!RAND_bytes(section->dtls_cookie_secret,
#endif /* OPENSSL_VERSION_NUMBER>=0x10101000L */
                sizeof section->dtls_cookie_secret)) {
            s_log(LOG_ERR, "DTLS cookie: RAND_bytes() failed");
            return 1; /* FAILED */
        }
        SSL_CTX_set_cookie_generate_cb(section->ctx, dtls_cookie_compute);
        SSL_CTX_set_cookie_verify_cb(section->ctx, dtls_verify_cookie);
        s_log(LOG_DEBUG, "DTLS cookie callbacks registered");
    }
#endif /* USE_DTLS */

    /* set supported protocol versions */
#if OPENSSL_VERSION_NUMBER>=0x10100000L
    if(section->min_proto_version) {
        if(!SSL_CTX_set_min_proto_version(section->ctx,
                section->min_proto_version)) {
            s_log(LOG_ERR, "Failed to set the minimum protocol version 0x%X",
                section->min_proto_version);
            return 1; /* FAILED */
        }
    }
    if(section->max_proto_version) {
        if(!SSL_CTX_set_max_proto_version(section->ctx,
                section->max_proto_version)) {
            s_log(LOG_ERR, "Failed to set the maximum protocol version 0x%X",
                section->max_proto_version);
            return 1; /* FAILED */
        }
    }
#endif /* OPENSSL_VERSION_NUMBER>=0x10100000L */

    current_section=section; /* setup current section for callbacks */

#if OPENSSL_VERSION_NUMBER>=0x10100000L
    /* set the security level */
    if(section->security_level>=0) {
        /* set the user-specified value */
        SSL_CTX_set_security_level(section->ctx, section->security_level);
        s_log(LOG_INFO, "User-specified security level set: %d",
            section->security_level);
    } else if(SSL_CTX_get_security_level(section->ctx)<DEFAULT_SECURITY_LEVEL) {
        /* set our default, as it is more secure than the OpenSSL default */
        SSL_CTX_set_security_level(section->ctx, DEFAULT_SECURITY_LEVEL);
        s_log(LOG_INFO, "stunnel default security level set: %d",
            DEFAULT_SECURITY_LEVEL);
    } else { /* our default is not more secure than the OpenSSL default */
        s_log(LOG_INFO, "OpenSSL security level is used: %d",
            SSL_CTX_get_security_level(section->ctx));
    }
#endif /* OpenSSL 1.1.0 or later */

    /* ciphers */
    if(section->cipher_list) {
        s_log(LOG_DEBUG, "Ciphers: %s", section->cipher_list);
        if(!SSL_CTX_set_cipher_list(section->ctx, section->cipher_list)) {
            ssl_error(NULL, "SSL_CTX_set_cipher_list");
            return 1; /* FAILED */
        }
    }

#ifndef OPENSSL_NO_TLS1_3
    /* ciphersuites */
    if(section->ciphersuites) {
        STACK_OF(SSL_CIPHER) *cipher_list, *tmp_cipher_list;
        char *tls12_cipher_list, *tls13_cipher_list;

        tmp_cipher_list=sk_SSL_CIPHER_dup(SSL_CTX_get_ciphers(section->ctx));
        if(!SSL_CTX_set_ciphersuites(section->ctx, section->ciphersuites)) {
            ssl_error(NULL, "SSL_CTX_set_ciphersuites");
            return 1; /* FAILED */
        }
        cipher_list=SSL_CTX_get_ciphers(section->ctx);
        tls12_cipher_list=compare_cipher_lists(tmp_cipher_list, cipher_list);
        sk_SSL_CIPHER_free(tmp_cipher_list);
        if(tls12_cipher_list) {
            s_log(LOG_DEBUG, "TLSv1.2 and below ciphers: %s", tls12_cipher_list);
            str_free(tls12_cipher_list);
        }
        tls13_cipher_list=get_tls13_cipher_list(cipher_list);
        if(tls13_cipher_list) {
            s_log(LOG_DEBUG, "TLSv1.3 ciphersuites: %s", tls13_cipher_list);
            str_free(tls13_cipher_list);
        }
    }
#endif /* TLS 1.3 */

    /* TLS options: configure the stunnel defaults first */
    /* OpenSSL option masks have API-defined essential types. */
    /* cppcheck-suppress misra-c2012-10.4 */
    (void)SSL_CTX_set_options(section->ctx, SSL_OP_NO_SSLv2|SSL_OP_NO_SSLv3);
    /* no session ticket gets sent to the client at all in TLSv1.2
       and below, but a stateful ticket will be sent in TLSv1.3 */
#ifdef SSL_OP_NO_TICKET
    if(!section->option.client && !section->option.session_resume) {
        (void)SSL_CTX_set_options(section->ctx, SSL_OP_NO_TICKET);
    }
#endif
#ifdef SSL_OP_NO_COMPRESSION
    /* we implemented a better way to disable compression if needed */
    (void)SSL_CTX_clear_options(section->ctx, SSL_OP_NO_COMPRESSION);
#endif /* SSL_OP_NO_COMPRESSION */

    /* TLS options: configure the user-specified values */
    (void)SSL_CTX_set_options(section->ctx,
        (SSL_OPTIONS_TYPE)(section->ssl_options_set));
#if OPENSSL_VERSION_NUMBER>=0x009080dfL && !defined(LIBRESSL_VERSION_NUMBER)
    (void)SSL_CTX_clear_options(section->ctx,
        (SSL_OPTIONS_TYPE)(section->ssl_options_clear));
#endif /* OpenSSL 0.9.8m or later */

    /* TLS options: log the configured values */
#if OPENSSL_VERSION_NUMBER>=0x009080dfL
    s_log(LOG_DEBUG,
        "TLS options: 0x%" PRIX64 " (+0x%" PRIX64 ", -0x%" PRIX64 ")",
        SSL_CTX_get_options(section->ctx),
        section->ssl_options_set, section->ssl_options_clear);
#else /* OpenSSL older than 0.9.8m */
    s_log(LOG_DEBUG, "TLS options: 0x%" PRIX64 " (+0x%" PRIX64 ")",
        SSL_CTX_get_options(section->ctx), section->ssl_options_set);
#endif /* OpenSSL 0.9.8m or later */

    /* initialize OpenSSL CONF options */
    if(conf_init(section))
        return 1; /* FAILED */

    /* setup mode of operation for the TLS state machine */
#ifdef SSL_MODE_RELEASE_BUFFERS
    (void)SSL_CTX_set_mode(section->ctx,
        SSL_MODE_ENABLE_PARTIAL_WRITE |
        SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
        SSL_MODE_RELEASE_BUFFERS);
#else
    (void)SSL_CTX_set_mode(section->ctx,
        SSL_MODE_ENABLE_PARTIAL_WRITE |
        SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
#endif

    /* setup session tickets */
#if OPENSSL_VERSION_NUMBER >= 0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
    {
        int ticket_result;

        ticket_result=SSL_CTX_set_session_ticket_cb(section->ctx,
            generate_session_ticket_cb, decrypt_session_ticket_cb, NULL);
        if(!ticket_result) {
            ssl_error(NULL, "SSL_CTX_set_session_ticket_cb");
            return 1; /* FAILED */
        }
    }
#endif /* OpenSSL 1.1.1 or later */

#if OPENSSL_VERSION_NUMBER>=0x10000000L
    if(section->ticket_key && section->ticket_mac) {
        long ticket_result;

        ticket_result=SSL_CTX_set_tlsext_ticket_key_cb(section->ctx,
            ssl_tlsext_ticket_key_cb);
        if(!ticket_result) {
            ssl_error(NULL, "SSL_CTX_set_tlsext_ticket_key_cb");
            return 1; /* FAILED */
        }
    }
#endif /* OpenSSL 1.0.0 or later */

    /* setup session cache */
    if(!section->option.client) {
        unsigned servname_len=(unsigned)strlen(section->servname);
        if(servname_len>(unsigned)SSL_MAX_SSL_SESSION_ID_LENGTH)
            servname_len=(unsigned)SSL_MAX_SSL_SESSION_ID_LENGTH;
#ifndef OPENSSL_NO_TLS1_3
        /* suppress all tickets (stateful and stateless) in TLSv1.3 */
        if(!section->option.session_resume) {
            if(!SSL_CTX_set_num_tickets(section->ctx, 0)) {
                ssl_error(NULL, "SSL_CTX_set_num_tickets");
                return 1; /* FAILED */
            }
        }
#endif /* TLS 1.3 */
        if(!SSL_CTX_set_session_id_context(section->ctx,
                (unsigned char *)section->servname, servname_len)) {
            ssl_error(NULL, "SSL_CTX_set_session_id_context");
            return 1; /* FAILED */
        }
    }
    if(section->option.session_resume) {
        (void)SSL_CTX_set_session_cache_mode(section->ctx,
            SSL_SESS_CACHE_BOTH | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    } else {
        (void)SSL_CTX_set_session_cache_mode(section->ctx, SSL_SESS_CACHE_OFF);
    }
    s_log(LOG_INFO, "Session resumption %s", section->option.session_resume
        ? "enabled" : "disabled");
    (void)SSL_CTX_sess_set_cache_size(section->ctx, section->session_size);
    (void)SSL_CTX_set_timeout(section->ctx, section->session_timeout);
    SSL_CTX_sess_set_new_cb(section->ctx, sess_new_cb);
    SSL_CTX_sess_set_get_cb(section->ctx, sess_get_cb);
    SSL_CTX_sess_set_remove_cb(section->ctx, sess_remove_cb);

    /* set info callback */
    SSL_CTX_set_info_callback(section->ctx, info_callback);

    /* load certificate and private key to be verified by the peer server */
    if(auth_init(section))
        return 1; /* FAILED */

    /* initialize verification of the peer server certificate */
    if(verify_section_init(section))
        return 1; /* FAILED */

    /* OCSP stapling */
#ifndef OPENSSL_NO_OCSP
    if(ocsp_init(section))
        return 1; /* FAILED */
#endif /* OPENSSL_NO_OCSP */

    /* initialize the DH/ECDH key agreement */
#ifndef OPENSSL_NO_TLSEXT
    if(!section->option.client) {
        long sni_result;

#ifdef USE_EARLY_SNI
        /* Secondary sections can be configured after the primary SSL_CTX. */
        if(!socket_type_is_datagram(section->sock_type))
            SSL_CTX_set_client_hello_cb(section->ctx, client_hello_cb, NULL);
#endif
        sni_result=SSL_CTX_set_tlsext_servername_callback(section->ctx,
            servername_cb);
        if(!sni_result) {
            ssl_error(NULL, "SSL_CTX_set_tlsext_servername_callback");
            return 1; /* FAILED */
        }
    }
#endif /* OPENSSL_NO_TLSEXT */
#ifndef OPENSSL_NO_DH
    (void)dh_init(section); /* ignore the result (errors are not critical) */
#endif /* OPENSSL_NO_DH */
#ifndef OPENSSL_NO_ECDH
    if(ecdh_init(section))
        return 1; /* FAILED */
#endif /* OPENSSL_NO_ECDH */

    return 0; /* OK */
}

/**************************************** cleanup TLS context */

/*
 * free anything allocate from context_init() and callbacks
 * also free any cached data allocated in client.c
 */
void context_cleanup(SERVICE_OPTIONS *section) {
    if(section->servname) /* after options_defaults() */
        s_log(LOG_DEBUG, "Cleaning up context [%s]", section->servname);

#if !defined(OPENSSL_NO_OCSP) && OPENSSL_VERSION_NUMBER>=0x10002000L
    ocsp_cleanup(section);
#endif /* !defined(OPENSSL_NO_OCSP) && OpenSSL version 1.0.2 or later */
    str_free(section->chain);
    if(section->session)
        SSL_SESSION_free(section->session);
    if(section->ctx)
        SSL_CTX_free(section->ctx);
}

/**************************************** SNI callback */

#ifndef OPENSSL_NO_TLSEXT

#ifdef USE_EARLY_SNI
NOEXPORT int client_hello_cb(SSL *ssl, int *ad, void *arg) {
    CLI *c=SSL_get_ex_data(ssl, index_ssl_cli);
    char name[TLSEXT_MAXLEN_host_name+1];

    (void)arg; /* squash the unused parameter warning */
    if(!c->primary->servername_list_head)
        return SSL_CLIENT_HELLO_SUCCESS;
    if(client_hello_name(ssl, name)) {
        *ad=SSL_AD_DECODE_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if(c->sni_name) { /* repeated ClientHello: never switch services twice */
        /* RFC 6066 omits server_name during renegotiation. */
        if(!*name || !strcmp(c->sni_name, name))
            return SSL_CLIENT_HELLO_SUCCESS;
        s_log(LOG_WARNING, "SNI: hostname changed during handshake");
        *ad=SSL_AD_ILLEGAL_PARAMETER;
        return SSL_CLIENT_HELLO_ERROR;
    }

    c->sni_name=str_dup(name);
    if(sni_route(c, name) || sni_bind_session(c)) {
        *ad=SSL_AD_INTERNAL_ERROR;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

/* Decode the single RFC 6066 host_name entry accepted by OpenSSL.
 * Although RFC 6066 allows other name types, OpenSSL requires the
 * ServerNameList to contain only one host_name entry and rejects any
 * additional entries.  Match its parser so early routing cannot accept
 * a ClientHello that OpenSSL will later reject.  Empty hostnames and
 * absent extensions both produce an empty result. */
NOEXPORT int client_hello_name(SSL *ssl, char *name) {
    const unsigned char *ext;
    size_t len, i;

    name[0]='\0';
    if(!SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &ext, &len))
        return 0;
    if(len<5 || len>5+TLSEXT_MAXLEN_host_name ||
            256U*ext[0]+ext[1]!=len-2 || ext[2]!=TLSEXT_NAMETYPE_host_name ||
            256U*ext[3]+ext[4]!=len-5 || memchr(ext+5, 0, len-5))
        return 1;
    for(i=0; i<len-5; ++i) {
        unsigned char ch=ext[5+i];

        name[i]=(char)(ch>='A' && ch<='Z' ? ch+('a'-'A') : ch);
    }
    name[i]='\0';
    return 0;
}

/* OpenSSL checks the session ID context for tickets as well as cached
 * sessions.  Set it before session lookup, not in the servername callback.
 * Each complete C string includes its delimiter; the binary prefix cannot
 * match the old (possibly truncated) section name. */
NOEXPORT int sni_bind_session(CLI *c) {
    unsigned char id[2+EVP_MAX_MD_SIZE]={0, 1};
    const char *error=NULL;

    if(session_resume_enabled(c)) {
        const char *primary=c->primary->servname, *service=c->opt->servname;
        EVP_MD_CTX *md=EVP_MD_CTX_new();
        unsigned int len;
        int ok;

        ok=md && EVP_DigestInit_ex(md, EVP_sha256(), NULL) &&
            EVP_DigestUpdate(md, primary, strlen(primary)+1) &&
            EVP_DigestUpdate(md, service, strlen(service)+1) &&
            EVP_DigestUpdate(md, c->sni_name, strlen(c->sni_name)+1) &&
            EVP_DigestFinal_ex(md, id+2, &len) && len>=SSL_MAX_SID_CTX_LENGTH-2;
        EVP_MD_CTX_free(md);
        if(!ok)
            error="SNI: failed to compute session ID context digest";
    } else {
        /* Suppressing new tickets alone does not reject cached sessions. */
        id[1]=0;
        if(RAND_bytes(id+2, SSL_MAX_SID_CTX_LENGTH-2)<=0)
            error="SNI: failed to generate random session ID context";
        else if(!SSL_set_num_tickets(c->ssl, 0))
            error="SNI: failed to suppress session tickets";
        (void)SSL_set_options(c->ssl, SSL_OP_NO_TICKET);
    }
    if(!error) {
        if(SSL_set_session_id_context(c->ssl, id, SSL_MAX_SID_CTX_LENGTH))
            return 0;
        error="SNI: failed to set session ID context";
    }
    if(ERR_peek_error())
        ssl_error(c, error);
    else
        s_log(LOG_ERR, "%s", error);
    return 1;
}
#endif /* USE_EARLY_SNI */

NOEXPORT int servername_cb(SSL *ssl, int *ad, void *arg) {
    CLI *c=SSL_get_ex_data(ssl, index_ssl_cli);
    const char *name;

    (void)arg; /* squash the unused parameter warning */
#ifdef USE_EARLY_SNI
    if(!SSL_is_dtls(ssl) && c->primary->servername_list_head) {
        /* Only acknowledge the ClientHello name. Older OpenSSL may return
         * the session's hostname instead on PSK handshakes. */
        if(!c->sni_name) {
            s_log(LOG_ERR, "SNI: missing ClientHello routing decision");
            *ad=SSL_AD_INTERNAL_ERROR;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        return *c->sni_name ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
    }
#endif
    if(!c->opt->servername_list_head) {
        s_log(LOG_DEBUG, "SNI: no virtual services defined");
        return SSL_TLSEXT_ERR_OK;
    }
#if defined(LIBRESSL_VERSION_NUMBER) && !defined(OPENSSL_NO_TLS1_3)
    if(SSL_version(ssl)==TLS1_3_VERSION) {
        /* LibreSSL currently issues no TLS 1.3 tickets.  Request none,
         * but fail closed independently if it ever reports resumption. */
        if(SSL_session_reused(ssl)) {
            s_log(LOG_WARNING, "SNI: unexpected TLS 1.3 resumption on LibreSSL");
            *ad=SSL_AD_HANDSHAKE_FAILURE;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
        if(!SSL_set_num_tickets(ssl, 0)) {
            *ad=SSL_AD_INTERNAL_ERROR;
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        }
    }
#endif
    name=SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if(sni_route(c, name)) {
        *ad=SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return name ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}

/* The primary's SNI list holds a reference to each target across reloads. */
NOEXPORT int sni_route(CLI *c, const char *name) {
    SERVERNAME_LIST *list;
    SSL_CTX *ctx;

    if(!name || !*name) {
        s_log(LOG_NOTICE, "SNI: no servername received");
        return 0;
    }

    /* find a matching section */
    s_log(LOG_INFO, "SNI: requested servername: %s", name);
    for(list=c->opt->servername_list_head; list; list=list->next)
        if(matches_wildcard(name, list->servername))
            break;
    if(!list) {
        s_log(LOG_ERR, "SNI: no pattern matched servername: %s", name);
        return 0;
    }
    s_log(LOG_DEBUG, "SNI: matched pattern: %s", list->servername);

    /* switch to the new section */
    ctx=list->opt->ctx;
    if(!SSL_set_SSL_CTX(c->ssl, ctx)) {
        ssl_error(c, "SSL_set_SSL_CTX");
        return 1;
    }
    c->opt=list->opt;
    SSL_set_verify(c->ssl, SSL_CTX_get_verify_mode(ctx),
        SSL_CTX_get_verify_callback(ctx));
#if defined(USE_EARLY_SNI) && !defined(OPENSSL_NO_PSK)
    /* SSL_new() copied the callback from the primary context. */
    if(c->sni_name)
        SSL_set_psk_server_callback(c->ssl, c->opt->psk_keys ? psk_server_callback : NULL);
#endif
    s_log(LOG_NOTICE, "SNI: switched to service [%s]", c->opt->servname);
#ifdef USE_LIBWRAP
    libwrap_auth(c); /* retry on a service switch */
#endif /* USE_LIBWRAP */
    return 0;
}

NOEXPORT int matches_wildcard(const char *servername, const char *pattern) {
    if(!servername || !pattern)
        return 0;
    if(*pattern=='*') { /* wildcard comparison */
        ssize_t diff=(ssize_t)strlen(servername)-((ssize_t)strlen(pattern)-1);
        if(diff<0) /* pattern longer than servername */
            return 0;
        return !strcasecmp(servername+diff, pattern+1);
    } else { /* string comparison */
        return !strcasecmp(servername, pattern);
    }
}

#endif /* OPENSSL_NO_TLSEXT */

/**************************************** DH initialization */

#ifndef OPENSSL_NO_DH

#if OPENSSL_VERSION_NUMBER<0x10100000L

/* this is needed for dhparam.c generated with OpenSSL >= 1.1.0
 * to be linked against the older versions */
int DH_set0_pqg(DH *dh, BIGNUM *p, BIGNUM *q, BIGNUM *g) {
    if(!p || !g) /* q is optional */
        return 0;
    BN_free(dh->p);
    BN_free(dh->q);
    BN_free(dh->g);
    dh->p=p;
    dh->q=q;
    dh->g=g;
    if(q)
        dh->length=BN_num_bits(q);
    return 1;
}

NOEXPORT STACK_OF(SSL_CIPHER) *SSL_CTX_get_ciphers(const SSL_CTX *ctx) {
    return ctx->cipher_list;
}

#endif /* OPENSSL_VERSION_NUMBER<0x10100000L */

NOEXPORT int dh_init(SERVICE_OPTIONS *section) {
    DH *dh=NULL;
    CRYPTO_RWLOCK *lock;
    int i, n;
    char description[128];
    STACK_OF(SSL_CIPHER) *ciphers;
    NAME_LIST *ptr;

    section->option.dh_temp_params_set=0; /* disable by default */

    /* check if DH is needed for this section */
    if(section->option.client) {
        s_log(LOG_INFO, "DH initialization skipped: client section");
        return 0; /* OK */
    }
    ciphers=SSL_CTX_get_ciphers(section->ctx);
    if(!ciphers)
        return 1; /* ERROR (unlikely) */
    n=sk_SSL_CIPHER_num(ciphers);
    for(i=0; i<n; ++i) {
        const char *description_result;

        *description='\0';
        description_result=SSL_CIPHER_description(
            sk_SSL_CIPHER_value(ciphers, i),
            description, sizeof description);
        if(!description_result) {
            ssl_error(NULL, "SSL_CIPHER_description");
            return 1; /* FAILED */
        }
        /* s_log(LOG_INFO, "Ciphersuite: %s", description); */
        if(strstr(description, " Kx=DH")) {
            s_log(LOG_INFO, "DH initialization needed for %s",
                SSL_CIPHER_get_name(sk_SSL_CIPHER_value(ciphers, i)));
            break;
        }
    }
    if(i==n) { /* no DH ciphers found */
        s_log(LOG_INFO, "DH initialization skipped: no DH ciphersuites");
        return 0; /* OK */
    }

    s_log(LOG_DEBUG, "DH initialization");
#ifndef OPENSSL_NO_ENGINE
    if(!section->engine) /* cert is a file and not an identifier */
#endif
        for(ptr=section->cert; ptr && !dh; ptr=ptr->next) {
#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
            dh=dh_load_from_store(ptr->name);
#else /* OpenSSL 1.1.1 or later */
            dh=dh_read(ptr->name);
#endif /* OpenSSL 1.1.1 or later */
        }
    if(dh) {
        long success;

        /* OpenSSL implements this typed macro through SSL_CTX_ctrl(). */
        /* cppcheck-suppress misra-c2012-11.2 */
        success=SSL_CTX_set_tmp_dh(section->ctx, dh);
        s_log(LOG_INFO, "%d-bit DH parameters loaded", 8*DH_size(dh));
        DH_free(dh);
        if(!success) {
            ssl_error(NULL, "SSL_CTX_set_tmp_dh");
            return 1; /* FAILED */
        }
        return 0; /* OK */
    }
    {
        long success;

        lock=s_read_lock(LOCK_DH);
        /* OpenSSL implements this typed macro through SSL_CTX_ctrl(). */
        /* cppcheck-suppress misra-c2012-11.2 */
        success=SSL_CTX_set_tmp_dh(section->ctx, dh_params);
        s_unlock(lock);
        if(!success) {
            ssl_error(NULL, "SSL_CTX_set_tmp_dh");
            return 1; /* FAILED */
        }
    }
    dh_temp_params=1; /* generate temporary DH parameters in cron */
    section->option.dh_temp_params_set=1; /* update this section in cron */
    s_log(LOG_INFO, "Using dynamic DH parameters");
    return 0; /* OK */
}

#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
NOEXPORT DH *dh_load_from_store(const char *uri)
{
    DH *dh=NULL;
    OSSL_STORE_CTX *store_ctx=NULL;

    store_ctx=OSSL_STORE_open(uri, NULL, NULL, NULL, NULL);
    if(!store_ctx)
        return NULL;

    while(!OSSL_STORE_eof(store_ctx)) {
        OSSL_STORE_INFO *object=OSSL_STORE_load(store_ctx);

        if(!object)
            continue;
        if(OSSL_STORE_INFO_get_type(object) == OSSL_STORE_INFO_PARAMS) {
            EVP_PKEY *pkey=OSSL_STORE_INFO_get0_PARAMS(object);

            if(pkey) {
                dh=EVP_PKEY_get1_DH(pkey);
                if(dh) {
                    OSSL_STORE_INFO_free(object);
                    break; /* found */
                }
            }
        }
        OSSL_STORE_INFO_free(object);
    }
    (void)OSSL_STORE_close(store_ctx);
    return dh;
}

#else /* OpenSSL 1.1.1 or later */
NOEXPORT DH *dh_read(char *cert) {
    DH *dh;
    BIO *bio;

    if(!cert) {
        s_log(LOG_DEBUG, "No certificate available to load DH parameters");
        return NULL; /* FAILED */
    }
    bio=BIO_new_file(cert, "r");
    if(!bio) {
        ssl_error(NULL, "BIO_new_file");
        return NULL; /* FAILED */
    }
    dh=PEM_read_bio_DHparams(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if(!dh) {
        while(ERR_get_error())
            ; /* OpenSSL error queue cleanup */
        s_log(LOG_DEBUG, "Could not load DH parameters from %s", cert);
        return NULL; /* FAILED */
    }
    s_log(LOG_DEBUG, "Using DH parameters from %s", cert);
    return dh;
}
#endif /* OpenSSL 1.1.1 or later */

#endif /* OPENSSL_NO_DH */

/**************************************** ECDH initialization */

#ifndef OPENSSL_NO_ECDH

#if OPENSSL_VERSION_NUMBER < 0x10101000L
/* simplified version that only supports a single curve */
NOEXPORT int SSL_CTX_set1_groups_list(SSL_CTX *ctx, char *list) {
    int nid;
    EC_KEY *ecdh;

    nid=OBJ_txt2nid(list);
    if(nid==NID_undef) {
        s_log(LOG_ERR, "Unsupported curve: %s", list);
        return 0; /* FAILED */
    }
    ecdh=EC_KEY_new_by_curve_name(nid);
    if(!ecdh) {
        ssl_error(NULL, "EC_KEY_new_by_curve_name");
        return 0; /* FAILED */
    }
    if(!SSL_CTX_set_tmp_ecdh(ctx, ecdh)) {
        ssl_error(NULL, "SSL_CTX_set_tmp_ecdh");
        EC_KEY_free(ecdh);
        return 0; /* FAILED */
    }
    EC_KEY_free(ecdh);
    return 1; /* OK */
}
#endif /* OpenSSL version < 1.1.1 */

NOEXPORT int ecdh_init(SERVICE_OPTIONS *section) {
    s_log(LOG_DEBUG, "ECDH initialization");
    if(!SSL_CTX_set1_groups_list(section->ctx, section->curves)) {
        s_log(LOG_ERR, "Invalid groups list in 'curves'");
        return 1; /* FAILED */
    }
    s_log(LOG_DEBUG, "ECDH initialized with curves %s", section->curves);
    return 0; /* OK */
}

#endif /* OPENSSL_NO_ECDH */

/**************************************** initialize OpenSSL CONF */

NOEXPORT int conf_init(SERVICE_OPTIONS *section) {
#if OPENSSL_VERSION_NUMBER>=0x10002000L && !defined(LIBRESSL_VERSION_NUMBER)
    SSL_CONF_CTX *cctx;
    NAME_LIST *curr;
    char *cmd, *param;

    if(!section->config)
        return 0; /* OK */
    cctx=SSL_CONF_CTX_new();
    if(!cctx) {
        ssl_error(NULL, "SSL_CONF_CTX_new");
        return 1; /* FAILED */
    }
    SSL_CONF_CTX_set_ssl_ctx(cctx, section->ctx);
    (void)SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE);
    (void)SSL_CONF_CTX_set_flags(cctx, section->option.client ?
        SSL_CONF_FLAG_CLIENT : SSL_CONF_FLAG_SERVER);
    (void)SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_CERTIFICATE);

    for(curr=section->config; curr; curr=curr->next) {
        cmd=str_dup(curr->name);
        param=strchr(cmd, ':');
        if(param)
            *param++='\0';
        switch(SSL_CONF_cmd(cctx, cmd, param)) {
        case 2:
            s_log(LOG_DEBUG, "OpenSSL config \"%s\" set to \"%s\"", cmd, param);
            break;
        case 1:
            s_log(LOG_DEBUG, "OpenSSL config command \"%s\" executed", cmd);
            break;
        case -2:
            s_log(LOG_ERR,
                "OpenSSL config command \"%s\" was not recognised", cmd);
            str_free(cmd);
            SSL_CONF_CTX_free(cctx);
            return 1; /* FAILED */
        case -3:
            s_log(LOG_ERR,
                "OpenSSL config command \"%s\" requires a parameter", cmd);
            str_free(cmd);
            SSL_CONF_CTX_free(cctx);
            return 1; /* FAILED */
        default:
            ssl_error(NULL, "SSL_CONF_cmd");
            str_free(cmd);
            SSL_CONF_CTX_free(cctx);
            return 1; /* FAILED */
        }
        str_free(cmd);
    }

    if(!SSL_CONF_CTX_finish(cctx)) {
        ssl_error(NULL, "SSL_CONF_CTX_finish");
        SSL_CONF_CTX_free(cctx);
        return 1; /* FAILED */
    }
    SSL_CONF_CTX_free(cctx);
#else /* OpenSSL earlier than 1.0.2 */
    (void)section; /* squash the unused parameter warning */
#endif /* OpenSSL 1.0.2 or later */
    return 0; /* OK */
}

/**************************************** initialize authentication */

NOEXPORT int auth_init(SERVICE_OPTIONS *section) {
    int cert_needed=1, key_needed=1;
#if !defined(OPENSSL_NO_ENGINE) || (OPENSSL_VERSION_NUMBER<0x10101000L || defined(LIBRESSL_VERSION_NUMBER))
    NAME_LIST *ptr;
#endif

    /* initialize PSK */
#ifndef OPENSSL_NO_PSK
    if(section->psk_keys) {
        if(section->option.client)
            SSL_CTX_set_psk_client_callback(section->ctx, psk_client_callback);
        else
            SSL_CTX_set_psk_server_callback(section->ctx, psk_server_callback);
    }
#endif /* !defined(OPENSSL_NO_PSK) */

    /* initialize the client cert engine */
#if !defined(OPENSSL_NO_ENGINE) && (OPENSSL_VERSION_NUMBER>=0x0090809fL && !defined(LIBRESSL_VERSION_NUMBER))
    /* SSL_CTX_set_client_cert_engine() was introduced in OpenSSL 0.9.8i */
    if(section->option.client && section->engine) {
        if(SSL_CTX_set_client_cert_engine(section->ctx, section->engine)) {
            s_log(LOG_INFO, "Client certificate engine (%s) enabled",
                ENGINE_get_id(section->engine));
        } else { /* no client certificate functionality in this engine */
            while(ERR_get_error())
                ; /* OpenSSL error queue cleanup */
            s_log(LOG_INFO, "Client certificate engine (%s) not supported",
                ENGINE_get_id(section->engine));
        }
    }
#endif

    /* certificate and private key are optional in client sections
     * and in server sections using PSK authentication */
    if(!section->cert) {
        s_log(LOG_DEBUG, "No certificate specified");
        return 0; /* OK */
    }

    /* load the certificate and private key */
#ifndef OPENSSL_NO_ENGINE
    if(section->engine) { /* try to use the engine first */
        (void)load_key_engine(section, section->key, &key_needed);
        for(ptr=section->cert; ptr && cert_needed; ptr=ptr->next) {
            (void)load_cert_engine(section, ptr->name, &cert_needed);
            (void)load_key_engine(section, ptr->name, &key_needed);
        }
    }
#endif
#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
    if(load_objects(section, &cert_needed, &key_needed))
        return 1; /* FAILED */
#else /* OpenSSL 1.1.1 or later */
    (void)load_key_file(section, section->key, &key_needed);
    for(ptr=section->cert; ptr; ptr=ptr->next) {
        if(pkcs12_extension(ptr->name)) {
            (void)load_pkcs12_file(section, ptr->name, &cert_needed, &key_needed);
        } else {
            (void)load_cert_file(section, ptr->name, &cert_needed);
            (void)load_key_file(section, ptr->name, &key_needed);
        }
    }
#endif /* OpenSSL 1.1.1 or later */
    if(cert_needed || key_needed) {
        if(cert_needed)
            s_log(LOG_ERR, "Failed to load certificate");
        if(key_needed)
            s_log(LOG_ERR, "Failed to load private key");
        return 1; /* FAILED */
    }

    /* validate the private key against the certificate */
    if(!SSL_CTX_check_private_key(section->ctx)) {
        ssl_error(NULL, "Private key does not match the certificate");
        return 1; /* FAILED */
    }
    s_log(LOG_DEBUG, "Private key check succeeded");
    return 0; /* OK */
}

#ifndef OPENSSL_NO_PSK

NOEXPORT unsigned psk_client_callback(SSL *ssl, const char *hint,
    char *identity, unsigned max_identity_len,
    unsigned char *psk, unsigned max_psk_len) {
    CLI *c;
    size_t identity_len;

    (void)hint; /* squash the unused parameter warning */
    c=SSL_get_ex_data(ssl, index_ssl_cli);
    if(!c->opt->psk_selected) {
        s_log(LOG_ERR, "INTERNAL ERROR: No PSK identity selected");
        return 0;
    }
    /* the source seems to have its buffer large enough for
     * the trailing null character, but the manual page says
     * nothing about it -- lets play safe */
    identity_len=strlen(c->opt->psk_selected->identity)+1U;
    if(identity_len>max_identity_len) {
        s_log(LOG_ERR, "PSK identity too long (%lu>%d bytes)",
            (long unsigned)identity_len, max_identity_len);
        return 0;
    }
    if(c->opt->psk_selected->key_len>max_psk_len) {
        s_log(LOG_ERR, "PSK too long (%lu>%d bytes)",
            (long unsigned)c->opt->psk_selected->key_len, max_psk_len);
        return 0;
    }
    (void)strcpy(identity, c->opt->psk_selected->identity);
    (void)memcpy(psk, c->opt->psk_selected->key_val, c->opt->psk_selected->key_len);
    s_log(LOG_INFO, "PSK client configured for identity \"%s\"", identity);
    return (unsigned)(c->opt->psk_selected->key_len);
}

NOEXPORT unsigned psk_server_callback(SSL *ssl, const char *identity,
    unsigned char *psk, unsigned max_psk_len) {
    CLI *c;
    PSK_KEYS *found;

    c=SSL_get_ex_data(ssl, index_ssl_cli);
    found=psk_find(&c->opt->psk_sorted, identity);
    if(!found) {
        const char *cp=identity;
        while(*cp && isprint((unsigned char)*cp))
            cp++;
        if(*cp)
            s_log(LOG_INFO, "PSK identity not found (session resumption?)");
        else
            s_log(LOG_INFO, "PSK identity not found: %s", identity);
        return 0;
    }
    if(found->key_len>max_psk_len) {
        s_log(LOG_ERR, "PSK too long (%u>%u)", found->key_len, max_psk_len);
        return 0;
    }
    (void)memcpy(psk, found->key_val, found->key_len);
    s_log(LOG_NOTICE, "Key configured for PSK identity \"%s\"", identity);
    c->flag.psk_found=1;
    return found->key_len;
}

NOEXPORT int psk_compar(const void *a, const void *b) {
    const PSK_KEYS *const *a_key=a, *const *b_key=b;
    const PSK_KEYS *x=*a_key, *y=*b_key;

#if 0
    s_log(LOG_DEBUG, "PSK cmp: %s %s", x->identity, y->identity);
#endif
    return strcmp(x->identity, y->identity);
}

void psk_sort(PSK_TABLE *table, PSK_KEYS *head) {
    PSK_KEYS *curr;
    size_t i;

    table->num=0;
    for(curr=head; curr; curr=curr->next)
        ++table->num;
    s_log(LOG_INFO, "PSK identities: %lu retrieved",
        (long unsigned)table->num);
    table->val=str_alloc_detached(table->num*sizeof(PSK_KEYS *));
    curr=head;
    for(i=0; i<table->num; ++i) {
        table->val[i]=curr;
        curr=curr->next;
    }
    /* The standard sort is safer than maintaining a custom implementation. */
    /* cppcheck-suppress misra-c2012-21.9 */
    qsort(table->val, table->num, sizeof(PSK_KEYS *), psk_compar);
#if 0
    for(i=0; i<table->num; ++i)
        s_log(LOG_DEBUG, "PSK table: %s", table->val[i]->identity);
#endif
}

PSK_KEYS *psk_find(const PSK_TABLE *table, const char *identity) {
    PSK_KEYS key, *ptr=&key, **ret;

    key.identity=identity;
    /* The standard search matches the table ordering established above. */
    /* cppcheck-suppress misra-c2012-21.9 */
    ret=bsearch(&ptr,
        table->val, table->num, sizeof(PSK_KEYS *), psk_compar);
    return ret ? *ret : NULL;
}

#endif /* !defined(OPENSSL_NO_PSK) */

#if OPENSSL_VERSION_NUMBER<0x10101000L || defined(LIBRESSL_VERSION_NUMBER)

NOEXPORT int pkcs12_extension(const char *filename) {
    const char *ext=strrchr(filename, '.');
    return ext && (!strcasecmp(ext, ".p12") || !strcasecmp(ext, ".pfx"));
}

NOEXPORT int load_pkcs12_file(SERVICE_OPTIONS *section, const char *file,
    int *cert_needed, int *key_needed) {
    size_t len;
    int i, success;
    BIO *bio=NULL;
    PKCS12 *p12=NULL;
    X509 *cert=NULL;
    STACK_OF(X509) *ca=NULL;
    EVP_PKEY *pkey=NULL;
    char pass[PEM_BUFSIZE];

    if(!file || !cert_needed || !key_needed || !*key_needed)
        return 0; /* skip */

    s_log(LOG_INFO, "Loading certificate and private key from file: %s", file);
    if(file_permissions(file))
        return 1; /* FAILED */

    bio=BIO_new_file(file, "rb");
    if(!bio) {
        ssl_error(NULL, "BIO_new_file");
        return 1; /* FAILED */
    }
    p12=d2i_PKCS12_bio(bio, NULL);
    if(!p12) {
        ssl_error(NULL, "d2i_PKCS12_bio");
        BIO_free(bio);
        return 1; /* FAILED */
    }
    BIO_free(bio);

    /* try the cached value first */
    set_prompt(file);
    len=(size_t)cache_passwd_get_cb(pass, sizeof pass, 0, NULL);
    if(len>=sizeof pass)
        len=sizeof pass-1;
    pass[len]='\0'; /* null-terminate */
    success=PKCS12_parse(p12, pass, &pkey, &cert, &ca);

    /* invoke the UI */
    for(i=0; !success && i<3; i++) {
        if(!ui_retry())
            break;
        if(i>0)
            s_log(LOG_ERR, "Wrong passphrase: retrying");

        /* invoke the UI on subsequent calls */
        len=(size_t)cache_passwd_set_cb(pass, sizeof pass, 0, NULL);
        if(len>=sizeof pass)
            len=sizeof pass-1;
        pass[len]='\0'; /* null-terminate */
        success=PKCS12_parse(p12, pass, &pkey, &cert, &ca);
    }
    if(!success) {
        ssl_error(NULL, "PKCS12_parse");
        PKCS12_free(p12);
        return 1; /* FAILED */
    }

    PKCS12_free(p12);

    if(!SSL_CTX_use_certificate(section->ctx, cert)) {
        ssl_error(NULL, "SSL_CTX_use_certificate");
        return 1; /* FAILED */
    }
    *cert_needed=0;
    if(!SSL_CTX_use_PrivateKey(section->ctx, pkey)) {
        ssl_error(NULL, "SSL_CTX_use_PrivateKey");
        return 1; /* FAILED */
    }
    *key_needed=0;
#if OPENSSL_VERSION_NUMBER>=0x10002000L && !defined(LIBRESSL_VERSION_NUMBER)
    if(!SSL_CTX_set0_chain(section->ctx, ca)) {
        ssl_error(NULL, "SSL_CTX_set0_chain");
        return 1; /* FAILED */
    }
#else /* OPENSSL_VERSION_NUMBER>=0x10002000L */
    /* FIXME: implement for OpenSSL older than 1.0.2 */
#if 0
    /* struct cert_st is private, so the following code won't build */
    if(section->ctx->cert->key->chain)
        sk_X509_pop_free(section->ctx->cert->key->chain, X509_free);
    section->ctx->cert->key->chain=ca;
#endif
    sk_X509_pop_free(ca, X509_free); /* just free the memory */
#endif /* OPENSSL_VERSION_NUMBER>=0x10002000L */
    s_log(LOG_INFO, "Certificate and private key loaded from file: %s", file);
    return 0; /* OK */
}

NOEXPORT int load_cert_file(SERVICE_OPTIONS *section, const char *file, int *cert_needed) {
    if(!file)
        return 0; /* skip */

    if(cert_needed && *cert_needed) {
        s_log(LOG_INFO, "Loading certificate from file: %s", file);
        /* add the first certificate found in the file to the certificate store,
         * clear any existing chain associated with the current certificate of
         * ctx, and add the other certs to the store of chain certificates */
        if(!SSL_CTX_use_certificate_chain_file(section->ctx, file)) {
            ssl_error(NULL, "SSL_CTX_use_certificate_chain_file");
            return 1; /* FAILED */
        }
        *cert_needed=0;
        s_log(LOG_INFO, "Certificate loaded from file: %s", file);
    } else {
#if OPENSSL_VERSION_NUMBER >= 0x10002000L && !defined(LIBRESSL_VERSION_NUMBER)
        X509 *ca;
        BIO *bio;

        s_log(LOG_DEBUG, "Loading certificate chain from file: %s", file);
        bio=BIO_new_file(file, "rb");
        if(!bio) {
            ssl_error(NULL, "BIO_new_file");
            return 1; /* FAILED */
        }
        ca=X509_new();
        if(!ca) {
            ssl_error(NULL, "X509_new");
            BIO_free(bio);
            return 1; /* FAILED */
        }
        if(!PEM_read_bio_X509(bio, &ca, NULL, NULL)) {
            X509_free(ca);
            BIO_free(bio);
            ssl_error(NULL, "PEM_read_bio_X509");
            return 1; /* FAILED */
        }
        BIO_free(bio);
        if(!SSL_CTX_add1_chain_cert(section->ctx, ca)) {
            X509_free(ca);
            ssl_error(NULL, "SSL_CTX_add1_chain_cert");
            return 1; /* FAILED */
        }
        X509_free(ca);
        s_log(LOG_DEBUG, "Certificate chain loaded from file: %s", file);
#else
        s_log(LOG_ERR, "Per-cert chain loading requires OpenSSL 1.0.2 or later");
        return 1; /* FAILED */
#endif
    }
    return 0; /* OK */
}

NOEXPORT int load_key_file(SERVICE_OPTIONS *section, const char *file, int *key_needed) {
    int i, success;

    if(!file || !key_needed || !*key_needed)
        return 0; /* skip */

    s_log(LOG_INFO, "Loading private key from file: %s", file);
    if(file_permissions(file))
        return 1; /* FAILED */

    /* try the cached value first */
    set_prompt(file);
    SSL_CTX_set_default_passwd_cb(section->ctx, cache_passwd_get_cb);
    success=SSL_CTX_use_PrivateKey_file(section->ctx, file,
        SSL_FILETYPE_PEM);
    /* invoke the UI on subsequent calls */
    SSL_CTX_set_default_passwd_cb(section->ctx, cache_passwd_set_cb);

    /* invoke the UI */
    for(i=0; !success && i<3; i++) {
        if(!ui_retry())
            break;
        if(i>0)
            s_log(LOG_ERR, "Wrong passphrase: retrying");

        success=SSL_CTX_use_PrivateKey_file(section->ctx, file,
            SSL_FILETYPE_PEM);
    }
    if(!success) {
        ssl_error(NULL, "SSL_CTX_use_PrivateKey_file");
        return 1; /* FAILED */
    }
    *key_needed=0;
    s_log(LOG_INFO, "Private key loaded from file: %s", file);
    return 0; /* OK */
}

#endif /* OpenSSL older than 1.1.1 */

#ifndef OPENSSL_NO_ENGINE

NOEXPORT int load_cert_engine(SERVICE_OPTIONS *section, const char *file, int *cert_needed) {
    X509 *cert;

    if(!file || !cert_needed)
        return 0; /* skip */

    s_log(LOG_INFO, "Loading certificate from engine ID: %s", file);
    cert=engine_get_cert(section->engine, file);
    if(!cert)
        return 1; /* FAILED */
    if(!SSL_CTX_use_certificate(section->ctx, cert)) {
        ssl_error(NULL, "SSL_CTX_use_certificate");
        X509_free(cert);
        return 1; /* FAILED */
    }
    s_log(LOG_INFO, "Certificate loaded from engine ID: %s", file);
    X509_free(cert);
    *cert_needed=0;
    return 0; /* OK */
}

#endif /* !defined(OPENSSL_NO_ENGINE) */

#ifndef OPENSSL_NO_ENGINE

NOEXPORT int load_key_engine(SERVICE_OPTIONS *section, const char *file, int *key_needed) {
    int i;
    EVP_PKEY *pkey;

    if(!file || !key_needed || !*key_needed)
        return 0; /* skip */

    s_log(LOG_INFO, "Initializing private key on engine ID: %s", file);

    /* do not use caching for engine PINs to prevent device lockout */
    SSL_CTX_set_default_passwd_cb(section->ctx, ui_passwd_cb);

    for(i=0; i<3; i++) {
        pkey=ENGINE_load_private_key(section->engine, file,
            ui_stunnel, NULL);
        if(!pkey) {
            if(i<2) {
                int retry=ui_retry(); /* wrong PIN */

                if(retry) {
                    s_log(LOG_ERR, "Wrong PIN: retrying");
                    continue;
                }
            }
            ssl_error(NULL, "ENGINE_load_private_key");
            return 1; /* FAILED */
        }
        if(SSL_CTX_use_PrivateKey(section->ctx, pkey))
            break; /* success */
        ssl_error(NULL, "SSL_CTX_use_PrivateKey");
        return 1; /* FAILED */
    }
    s_log(LOG_INFO, "Private key initialized on engine ID: %s", file);
    *key_needed=0;
    return 0; /* OK */
}

#endif /* !defined(OPENSSL_NO_ENGINE) */

#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)

NOEXPORT int load_objects(SERVICE_OPTIONS *section, int *cert_needed, int *key_needed) {
    NAME_LIST *ptr;

    /* Try to open store from section->key resource and get the private key */
    if(!load_objects_from_store(section->ctx, section->key, NULL, key_needed))
        return 1; /* FAILED */

    /* Iterate over the certificate resource list and load certificates/keys from each store */
    for(ptr=section->cert; ptr; ptr=ptr->next) {
        if(!load_objects_from_store(section->ctx, ptr->name, cert_needed, key_needed))
            return 1; /* FAILED */
    }
    return 0; /* OK */
}

NOEXPORT int load_objects_from_store(SSL_CTX *ctx, const char *uri,
        int *cert_needed, int *key_needed) {
    static PW_CB_DATA cb_data={NULL, NULL};
    int i=0;

    if(!uri)
        return 1; /* skip */

    cb_data.prompt_info=uri;
    ERR_clear_error(); /* PROV_R_MISSING_CONFIG_DATA OpenSSL 3.5.0 */
    for(;;) {
        OSSL_STORE_CTX *store_ctx;
        int store_opened=0;

        store_ctx=OSSL_STORE_open(uri, ui_stunnel, &cb_data, NULL, NULL);
        if(store_ctx) {
            store_opened=1;
            while(!OSSL_STORE_eof(store_ctx)) {
                OSSL_STORE_INFO *object=OSSL_STORE_load(store_ctx);
                int store_type;

                if(!object)
                    continue;
                store_type=OSSL_STORE_INFO_get_type(object);
                switch(store_type) {
                case OSSL_STORE_INFO_PKEY:
                    if(key_needed && *key_needed) { /* found the first private key */
                        if(!SSL_CTX_use_PrivateKey(ctx,
                                OSSL_STORE_INFO_get0_PKEY(object))) {
                            ssl_error(NULL, "SSL_CTX_use_PrivateKey");
                            OSSL_STORE_INFO_free(object);
                            (void)OSSL_STORE_close(store_ctx);
                            return 0; /* FAILED */
                        }
                        s_log(LOG_INFO, "Private key loaded from: %s", uri);
                        *key_needed=0;
                    }
                    /* skip any private keys after the first one was loaded */
                    break;
                case OSSL_STORE_INFO_CERT:
                    if(cert_needed && *cert_needed) { /* found the first certificate */
                        if(!SSL_CTX_use_certificate(ctx,
                                OSSL_STORE_INFO_get0_CERT(object))) {
                            ssl_error(NULL, "SSL_CTX_use_certificate");
                            OSSL_STORE_INFO_free(object);
                            (void)OSSL_STORE_close(store_ctx);
                            return 0; /* FAILED */
                        }
                        s_log(LOG_INFO, "Certificate loaded from: %s", uri);
                        *cert_needed=0;
                    } else { /* found a subsequent certificate */
                        /* add it to the certificate chain */
                        if(!SSL_CTX_add1_chain_cert(ctx,
                                OSSL_STORE_INFO_get0_CERT(object))) {
                            ssl_error(NULL, "SSL_CTX_add1_chain_cert");
                            OSSL_STORE_INFO_free(object);
                            (void)OSSL_STORE_close(store_ctx);
                            return 0; /* FAILED */
                        }
                    }
                    break;
                default:
                    break; /* skip any other type */
                }
                OSSL_STORE_INFO_free(object);
            }
            (void)OSSL_STORE_close(store_ctx);
        }

        if((!key_needed || !*key_needed) && (!cert_needed || !*cert_needed)) {
            /* all done */
            ERR_clear_error();
            return 1; /* OK */
        }

        /* this attempt has failed, so the cached password
         * should not be used for the next attempt */
        clear_cached_password(&cb_data);
        s_log(LOG_DEBUG, "Cached password cleared");

        if(!ui_retry()) { /* process the error queue first */
            unsigned long version=OpenSSL_version_num();

            if(store_opened && version>=0x30000000UL && version<0x30000050UL)
                s_log(LOG_NOTICE, "%s has a known limitation when loading "
                    "non-exportable keys from external providers "
                    "(fixed in OpenSSL 3.0.5, PR #17554)",
                    OpenSSL_version(OPENSSL_VERSION));
            s_log(LOG_ERR, "Unrecoverable error: giving up");
            break;
        }

        if(++i>=3) { /* allow up to 3 attempts */
            s_log(LOG_ERR, "Wrong password or PIN: giving up");
            break;
        }

        s_log(LOG_WARNING, "Wrong password or PIN: retrying");
    }
    return 0; /* FAILED */
}

#else /* OpenSSL 1.1.1 or later */

/* additional caching layer on top of ui_passwd_cb() */

/* retrieve the cached passwd */
NOEXPORT int cache_passwd_get_cb(char *buf, int size,
        int rwflag, void *userdata) {
    int len=cached_len;

    (void)rwflag; /* squash the unused parameter warning */
    (void)userdata; /* squash the unused parameter warning */
    if(len<0 || size<0) /* the API uses signed integers */
        return 0;
    if(len>size) /* truncate the returned data if needed */
        len=size;
    memcpy(buf, cached_passwd, (size_t)len);
    return len;
}

/* cache the passwd retrieved from UI */
NOEXPORT int cache_passwd_set_cb(char *buf, int size,
        int rwflag, void *userdata) {
    memset(cached_passwd, 0, sizeof cached_passwd);
    cached_len=ui_passwd_cb(cached_passwd, sizeof cached_passwd,
        rwflag, userdata);
    return cache_passwd_get_cb(buf, size, rwflag, userdata);
}

NOEXPORT void set_prompt(const char *name) {
    char *prompt;

    prompt=str_printf("Enter %s passphrase:", name);
    EVP_set_pw_prompt(prompt);
    str_free(prompt);
}

#endif /* OpenSSL 1.1.1 or later */

NOEXPORT int ui_retry(void) {
    typedef struct {
        int lib;
        int reason;
    } retriable;
    const retriable retriables[]={
        {ERR_LIB_EVP /* 6 */, EVP_R_BAD_DECRYPT},
        {ERR_LIB_PEM /* 9 */, PEM_R_BAD_PASSWORD_READ},
        {ERR_LIB_PEM /* 9 */, PEM_R_BAD_DECRYPT},
        {ERR_LIB_ASN1 /* 13 */, -1},
        {ERR_LIB_PKCS12 /* 35 */, PKCS12_R_MAC_VERIFY_FAILURE},
#ifdef ERR_LIB_DSO
        {ERR_LIB_DSO /* 37 */, -1},
#endif
        {ERR_LIB_UI /* 40 */, UI_R_RESULT_TOO_LARGE},
        {ERR_LIB_UI /* 40 */, UI_R_RESULT_TOO_SMALL},
#ifdef UI_R_PROCESSING_ERROR
        {ERR_LIB_UI /* 40 */, UI_R_PROCESSING_ERROR},
#endif
#ifdef ERR_LIB_OSSL_STORE /* OpenSSL 1.1.1 */
        {ERR_LIB_OSSL_STORE /* 44 */, OSSL_STORE_R_BAD_PASSWORD_READ},
        {ERR_LIB_OSSL_STORE /* 44 */, OSSL_STORE_R_ERROR_VERIFYING_PKCS12_MAC},
#endif
#ifdef ERR_LIB_PROV /* OpenSSL 3.0 */
        {ERR_LIB_PROV /* 57 */, PROV_R_BAD_DECRYPT},
#endif
        /* libp11 hacks */
        {-1 /* libp11 */, 7 /* CKR_ARGUMENTS_BAD */},
        {-1 /* libp11 */, 0xa0 /* CKR_PIN_INCORRECT */},
        {0, 0}
    }, *r;
    char *errors[MAX_ERRORS];
    char *error_string;
    int i, retry=0;

    error_string=str_alloc(MAX_ERROR_LEN);
    for(i=0; i<MAX_ERRORS; i++) {
        unsigned long err=0;
        int line=0, flags=0, lib, reason;
        const char *file=NULL, *func=NULL, *data=NULL;

        /* pop an error from the error stack */
#if OPENSSL_VERSION_NUMBER>=0x30000000L
        err=ERR_get_error_all(&file, &line, &func, &data, &flags);
#else
        err=ERR_get_error_line(&file, &line);
#endif
        if(!err)
            break;

        /* save the error message for logging */
        ERR_error_string_n(err, error_string, MAX_ERROR_LEN);
        errors[i]=str_printf("ui_retry: %s%s%s:%d: %s%s%s",
            func && *func ? func : "",
            func && *func ? "@" : "",
            file, line, error_string,
            flags&ERR_TXT_STRING && data && *data ? ": " : "",
            flags&ERR_TXT_STRING && data && *data ? data : "");

        /* check whether this error should be retried */
        if(retry)
            continue; /* just save the remaining error messages */
        lib=ERR_GET_LIB(err);
        reason=ERR_GET_REASON(err);
        for(r=retriables; r->lib && r->reason; r++) {
            if(reason!=r->reason && r->reason!=-1)
                continue;
            if(lib==r->lib) {
                s_log(LOG_DEBUG, "ui_retry: retrying on lib=%d reason=%d",
                    lib, reason);
                retry=1;
                break;
            }
            if(r->lib==-1 && lib>=ERR_LIB_USER &&
                    !strcmp(ERR_lib_error_string(err), "PKCS#11 module")) {
                s_log(LOG_DEBUG, "ui_retry: retrying on lib=PKCS#11 reason=%d",
                    reason);
                retry=1;
                break;
            }
        }
        if(retry) /* we just decided to retry */
            continue;
        s_log(LOG_DEBUG, "ui_retry: giving up on lib=%d reason=%d",
            lib, reason);
    }
    str_free(error_string);
    ERR_clear_error(); /* in case more than MAX_ERRORS errors were collected */

    if(i==0) { /* there was no error in the queue */
        s_log(LOG_ERR, "ui_retry: giving up: No error");
    } else { /* log and free the collected error messages */
        while(i-->0) {
            s_log(LOG_ERR, "%s", errors[i]);
            str_free(errors[i]);
        }
    }

    return retry;
}

/**************************************** session tickets */

#if OPENSSL_VERSION_NUMBER >= 0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)

typedef struct {
    void *session_authenticated;
#if 0
    SOCKADDR_UNION addr;
#endif
} TICKET_DATA;

NOEXPORT int generate_session_ticket_cb(SSL *ssl, void *arg) {
    SSL_SESSION *sess;
    TICKET_DATA ticket_data;
#if 0
    SOCKADDR_UNION *addr;
    CRYPTO_RWLOCK *lock;
#endif
    int retval;

    (void)arg; /* squash the unused parameter warning */

    s_log(LOG_DEBUG, "Generate session ticket callback");

    sess=SSL_get1_session(ssl);
    if(!sess)
        return 0;
    (void)memset(&ticket_data, 0, sizeof(TICKET_DATA));

    ticket_data.session_authenticated=
        SSL_SESSION_get_ex_data(sess, index_session_authenticated);

#if 0
    /* TODO: add remote_start() invocation here */
    lock=s_read_lock(LOCK_ADDR);
    addr=SSL_SESSION_get_ex_data(sess, index_session_connect_address);
    if(addr)
        memcpy(&ticket_data.addr, addr, (size_t)sockaddr_len(addr));
    s_unlock(lock);
#endif

    retval=SSL_SESSION_set1_ticket_appdata(sess,
        &ticket_data, sizeof(TICKET_DATA));
    SSL_SESSION_free(sess);
    return retval;
}

NOEXPORT int decrypt_session_ticket_cb(SSL *ssl, SSL_SESSION *sess,
        const unsigned char *keyname, size_t keyname_len,
        SSL_TICKET_STATUS status, void *arg) {
    TICKET_DATA *ticket_data;
    size_t ticket_len;

    (void)ssl; /* squash the unused parameter warning */
    (void)keyname; /* squash the unused parameter warning */
    (void)keyname_len; /* squash the unused parameter warning */
    (void)arg; /* squash the unused parameter warning */

    s_log(LOG_DEBUG, "Decrypt session ticket callback");

    switch(status) {
    case SSL_TICKET_EMPTY:
    case SSL_TICKET_NO_DECRYPT:
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    case SSL_TICKET_SUCCESS:
    case SSL_TICKET_SUCCESS_RENEW:
        break;
    default:
        return SSL_TICKET_RETURN_ABORT;
    }

    if(!SSL_SESSION_get0_ticket_appdata(sess,
            (void **)&ticket_data, &ticket_len)) {
        s_log(LOG_WARNING, "Failed to get ticket application data");
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    }
    if(!ticket_data) {
        s_log(LOG_WARNING, "Invalid ticket application data value");
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    }
    if(ticket_len != sizeof(TICKET_DATA)) {
        s_log(LOG_WARNING, "Invalid ticket application data length");
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    }

    s_log(LOG_INFO, "Decrypted ticket for an authenticated session: %s",
        ticket_data->session_authenticated ? "yes" : "no");
    {
        int ex_data_result;

        ex_data_result=SSL_SESSION_set_ex_data(sess,
            index_session_authenticated, ticket_data->session_authenticated);
        if(!ex_data_result) {
            ssl_error(NULL, "SSL_SESSION_set_ex_data");
            return SSL_TICKET_RETURN_ABORT;
        }
    }

#if 0
    if(ticket_data->addr.sa.sa_family) {
        char *addr_txt;
        SOCKADDR_UNION *old_addr;
        CRYPTO_RWLOCK *lock;

        addr_txt=s_ntop(&ticket_data->addr, sockaddr_len(&ticket_data->addr));
        s_log(LOG_INFO, "Decrypted ticket persistence address: %s", addr_txt);
        str_free(addr_txt);
        lock=s_write_lock(LOCK_ADDR);
        old_addr=SSL_SESSION_get_ex_data(sess, index_session_connect_address);
        if(SSL_SESSION_set_ex_data(sess, index_session_connect_address, &ticket_data->addr)) {
            s_unlock(lock);
            str_free(old_addr); /* NULL pointers are ignored */
        } else { /* failed to store ticket_data->addr */
            s_unlock(lock);
            ssl_error(c, "SSL_SESSION_set_ex_data");
        }
    } else {
        s_log(LOG_INFO, "Decrypted ticket did not include a persistence address");
    }
#endif

    switch(status) {
    case SSL_TICKET_SUCCESS:
        return SSL_TICKET_RETURN_USE;
    case SSL_TICKET_SUCCESS_RENEW:
        return SSL_TICKET_RETURN_USE_RENEW;
    }
    return SSL_TICKET_RETURN_ABORT; /* it should never get executed */
}
#endif

#if OPENSSL_VERSION_NUMBER>=0x10000000L
NOEXPORT int ssl_tlsext_ticket_key_cb(SSL *ssl, unsigned char *key_name,
        unsigned char *iv, EVP_CIPHER_CTX *ctx, HMAC_CTX *hctx, int enc) {
    CLI *c=SSL_get_ex_data(ssl, index_ssl_cli);
    const SERVICE_OPTIONS *opt=c->opt;
    const EVP_CIPHER *cipher;

    s_log(LOG_DEBUG, "Session ticket processing callback");
#ifdef USE_EARLY_SNI
    /* OpenSSL uses the listener's callback after an SNI switch. Share
     * its keys only when early SNI also binds sessions to the service. */
    if(c->sni_name && !opt->ticket_key)
        opt=c->primary;
#endif
    if(!opt->ticket_key || !opt->ticket_mac) {
        s_log(LOG_WARNING, "No session ticket key pair configured");
        return 0; /* decline the ticket */
    }
    if(!HMAC_Init_ex(hctx, (const unsigned char *)opt->ticket_mac->key_val,
        opt->ticket_mac->key_len, EVP_sha256(), NULL)) {
        s_log(LOG_ERR, "HMAC_Init_ex failed");
        return -1;
    }
    cipher=opt->ticket_key->key_len==16 ? EVP_aes_128_cbc() : EVP_aes_256_cbc();
    if(enc) {
        /* The ticket callback supplies a 16-byte name even for a single key. */
        (void)memset(key_name, 0, 16);
        if(RAND_bytes(iv, EVP_CIPHER_iv_length(cipher))<=0) {
            s_log(LOG_ERR, "RAND_bytes failed");
            return -1;
        }
    }
    if(!EVP_CipherInit_ex(ctx, cipher, NULL,
            (const unsigned char *)opt->ticket_key->key_val, iv, enc)) {
        s_log(LOG_ERR, "EVP_CipherInit_ex failed");
        return -1;
    }
    /* TLS 1.3 replaces the ticket on resumption; earlier versions do not. */
    return !strcmp(SSL_get_version(ssl), "TLSv1.3") ? 2 : 1;
}
#endif /* OpenSSL 1.0.0 or later */

/**************************************** session callbacks */

/* Session resumption and external cache operations follow the effective
 * decision.  Early SNI requires both the listener and the selected service. */
int session_resume_enabled(const CLI *c) {
#ifdef USE_EARLY_SNI
    if(c->sni_name)
        return c->primary->option.session_resume &&
            c->opt->option.session_resume;
#endif
    return c->opt->option.session_resume;
}

NOEXPORT int sess_new_cb(SSL *ssl, SSL_SESSION *sess) {
    CLI *c;

    s_log(LOG_DEBUG, "New session callback");
    c=SSL_get_ex_data(ssl, index_ssl_cli);

    new_chain(c); /* new session -> we may have a new peer certificate chain */

    session_cache_save(c, sess);

    if(session_resume_enabled(c) && c->opt->option.sessiond)
        cache_new(&c->opt->sessiond_addr, sess);

    print_session_id("Session id", sess);

    return 0; /* the OpenSSL's manual is really bad -> use the source here */
}

void print_session_id(const char *txt, SSL_SESSION *sess) {
    const unsigned char *session_id;
    unsigned int session_id_length;
    char session_id_txt[2*SSL_MAX_SSL_SESSION_ID_LENGTH+1];

    session_id=SSL_SESSION_get_id(sess, &session_id_length);
    bin2hexstring(session_id, session_id_length,
        session_id_txt, sizeof session_id_txt);
    s_log(LOG_INFO, "%s: %s", txt, session_id_txt);
}

NOEXPORT void new_chain(CLI *c) {
    BIO *bio;
    int i, len;
    X509 *peer_cert;
    STACK_OF(X509) *sk;
    char *chain;

    if(c->opt->chain) /* already cached */
        return; /* this race condition is safe to ignore */
    bio=BIO_new(BIO_s_mem());
    if(!bio)
        return;
    sk=SSL_get_peer_cert_chain(c->ssl);
    for(i=0; sk && i<sk_X509_num(sk); i++) {
        int write_result;

        peer_cert=sk_X509_value(sk, i);
        write_result=PEM_write_bio_X509(bio, peer_cert);
        if(!write_result) {
            ssl_error(c, "PEM_write_bio_X509");
            (void)BIO_free(bio);
            return;
        }
    }
    if(!sk || !c->opt->option.client) {
        peer_cert=SSL_get_peer_certificate(c->ssl);
        if(peer_cert) {
            int success=PEM_write_bio_X509(bio, peer_cert);

            X509_free(peer_cert);
            if(!success) {
                ssl_error(c, "PEM_write_bio_X509");
                (void)BIO_free(bio);
                return;
            }
        }
    }
    len=BIO_pending(bio);
    if(len<=0) {
        s_log(LOG_INFO, "No peer certificate received");
        (void)BIO_free(bio);
        return;
    }
    /* prevent automatic deallocation of the cached value */
    chain=str_alloc_detached((size_t)len+1U);
    len=BIO_read(bio, chain, len);
    if(len<0) {
        s_log(LOG_ERR, "BIO_read failed");
        (void)BIO_free(bio);
        str_free(chain);
        return;
    }
    chain[len]='\0';
    (void)BIO_free(bio);
    c->opt->chain=chain; /* this race condition is safe to ignore */
    ui_new_chain(c->opt->section_number);
    s_log(LOG_DEBUG, "Peer certificate was cached (%d bytes)", len);
}

/* cache client sessions */
NOEXPORT void session_cache_save(CLI *c, SSL_SESSION *sess) {
    CRYPTO_RWLOCK *lock;

    if(!c->opt->option.client || !sess)
        return;

#if OPENSSL_VERSION_NUMBER>=0x10101000L && !defined(LIBRESSL_VERSION_NUMBER)
    if(!SSL_SESSION_is_resumable(sess))
        return;
#endif

    lock=s_write_lock(LOCK_SESSION);

    /* save per-destination client session */
    if(c->opt->connect_session) {
        if(c->opt->connect_session[c->idx])
            SSL_SESSION_free(c->opt->connect_session[c->idx]);
        c->opt->connect_session[c->idx]=SSL_SESSION_dup(sess);
    }

    /* save fallback client session */
    if(c->opt->session)
        SSL_SESSION_free(c->opt->session);
    c->opt->session=SSL_SESSION_dup(sess);

    s_unlock(lock);
}

#if OPENSSL_VERSION_NUMBER<0x10101000L
NOEXPORT SSL_SESSION *SSL_SESSION_dup(SSL_SESSION *src) {
    int der_len;
    unsigned char *der_data;
    unsigned char *tmp;
    const unsigned char *const_tmp;
    SSL_SESSION *dst;

    der_len=i2d_SSL_SESSION(src, NULL);
    if(der_len<=0)
        return NULL;
    der_data=str_alloc((size_t)der_len);
    tmp=der_data;
    der_len=i2d_SSL_SESSION(src, &tmp);
    if(der_len<=0) {
        str_free(der_data);
        return NULL;
    }
    const_tmp=der_data;
    dst=d2i_SSL_SESSION(NULL, &const_tmp, der_len);
    str_free(der_data);
    return dst;
}
#endif

NOEXPORT SSL_SESSION *sess_get_cb(SSL *ssl,
#if OPENSSL_VERSION_NUMBER>=0x10100000L || defined(LIBRESSL_VERSION_NUMBER)
        const
#endif
        unsigned char *key, int key_len, int *do_copy) {
    CLI *c;

    s_log(LOG_DEBUG, "Get session callback");
    *do_copy=0; /* allow the session to be freed automatically */
    c=SSL_get_ex_data(ssl, index_ssl_cli);
    if(session_resume_enabled(c) && c->opt->option.sessiond_lookup)
        return cache_get(&c->opt->sessiond_addr, key, key_len);
    return NULL; /* no session to resume */
}

NOEXPORT void sess_remove_cb(SSL_CTX *ctx, SSL_SESSION *sess) {
    (void)ctx; /* squash the unused parameter warning */

    s_log(LOG_DEBUG, "Remove session callback");
    cache_remove(sess);
}

/**************************************** sessiond functionality */

#define CACHE_CMD_NEW     0x00U
#define CACHE_CMD_GET     0x01U
#define CACHE_CMD_REMOVE  0x02U
#define CACHE_RESP_ERR    0x80U
#define CACHE_RESP_OK     0x81U

/* Only connection-private sessions are passed here: OpenSSL duplicates
 * a cached TLS 1.3 session before new_session_cb(), and cb_dup_addr()
 * allocates a separate copy of this ex-data slot when duplicating. */
NOEXPORT int cache_sessiond_set(SSL_SESSION *sess, SOCKADDR_UNION *addr) {
    SOCKADDR_UNION *copy, *old;
    socklen_t len=sockaddr_len(addr);

    copy=str_alloc_detached((size_t)len);
    (void)memcpy(copy, addr, (size_t)len);
    old=SSL_SESSION_get_ex_data(sess, index_session_sessiond);
    if(!SSL_SESSION_set_ex_data(sess, index_session_sessiond, copy)) {
        ssl_error(NULL, "SSL_SESSION_set_ex_data");
        str_free(copy);
        return 1;
    }
    str_free(old);
    return 0;
}

NOEXPORT void cache_new(SOCKADDR_UNION *addr, SSL_SESSION *sess) {
    unsigned char *val, *val_tmp;
    ssize_t val_len;
    const unsigned char *session_id;
    unsigned int session_id_length;

    if(cache_sessiond_set(sess, addr))
        return;
    val_len=i2d_SSL_SESSION(sess, NULL);
    if(val_len<=0) {
        ssl_error(NULL, "i2d_SSL_SESSION");
        return;
    }
    val_tmp=val=str_alloc((size_t)val_len);
    {
        int encoded_len;

        encoded_len=i2d_SSL_SESSION(sess, &val_tmp);
        if(encoded_len!=val_len) {
            ssl_error(NULL, "i2d_SSL_SESSION");
            str_free(val);
            return;
        }
    }

    session_id=SSL_SESSION_get_id(sess, &session_id_length);
    cache_transfer(addr, CACHE_CMD_NEW,
        SSL_SESSION_get_timeout(sess),
        session_id, session_id_length, val, (size_t)val_len, NULL, NULL);
    str_free(val);
}

NOEXPORT SSL_SESSION *cache_get(SOCKADDR_UNION *addr,
        const unsigned char *key, int key_len) {
    unsigned char *val=NULL;
    const unsigned char *val_tmp=NULL;
    size_t val_len=0;
    SSL_SESSION *sess;

    cache_transfer(addr, CACHE_CMD_GET, 0,
        key, (size_t)key_len, NULL, 0, &val, &val_len);
    if(!val)
        return NULL;
    val_tmp=val;
    /* d2i_SSL_SESSION() creates a fresh session for setting its ex-data. */
    sess=d2i_SSL_SESSION(NULL, &val_tmp, (long)val_len);
    str_free(val);
    if(sess && cache_sessiond_set(sess, addr)) {
        SSL_SESSION_free(sess);
        return NULL;
    }
    return sess;
}

NOEXPORT void cache_remove(SSL_SESSION *sess) {
    const unsigned char *session_id;
    unsigned int session_id_length;
    SOCKADDR_UNION *addr;

    addr=SSL_SESSION_get_ex_data(sess, index_session_sessiond);
    if(!addr)
        return;
    session_id=SSL_SESSION_get_id(sess, &session_id_length);
    cache_transfer(addr, CACHE_CMD_REMOVE, 0,
        session_id, session_id_length, NULL, 0, NULL, NULL);
}

#define MAX_VAL_LEN 512U
typedef struct {
    u_char version, type;
    u_short timeout;
    u_char key[SSL_MAX_SSL_SESSION_ID_LENGTH];
    u_char val[MAX_VAL_LEN];
} CACHE_PACKET;

NOEXPORT void cache_transfer(SOCKADDR_UNION *addr, const u_char type,
        const long timeout,
        const u_char *key, const size_t key_len,
        const u_char *val, const size_t val_len,
        unsigned char **ret, size_t *ret_len) {
    char session_id_txt[2*SSL_MAX_SSL_SESSION_ID_LENGTH+1];
    const char *type_description[]={"new", "get", "remove"};
    SOCKET s;
    ssize_t len;
    struct timeval t;
    CACHE_PACKET *packet;
    const size_t packet_header_len=sizeof(CACHE_PACKET)-MAX_VAL_LEN;
    size_t packet_len;

    if(ret) /* set error as the default result if required */
        *ret=NULL;

    /* log the request information */
    bin2hexstring(key, key_len, session_id_txt, sizeof session_id_txt);
    s_log(LOG_INFO,
        "cache_transfer: request=%s, timeout=%ld, id=%s, length=%lu",
        type_description[type], timeout, session_id_txt, (long unsigned)val_len);

    /* allocate UDP packet buffer */
    if(key_len>(size_t)SSL_MAX_SSL_SESSION_ID_LENGTH) {
        s_log(LOG_ERR, "cache_transfer: session id too big (%lu bytes)",
            (unsigned long)key_len);
        return;
    }
    if(val_len>MAX_VAL_LEN) {
        s_log(LOG_ERR, "cache_transfer: encoded session too big (%lu bytes)",
            (unsigned long)key_len);
        return;
    }
    packet=str_alloc(sizeof(CACHE_PACKET));

    /* setup packet */
    packet->version=1;
    packet->type=type;
    packet->timeout=htons((u_short)(timeout<64800?timeout:64800));/* 18 hours */
    (void)memcpy(packet->key, key, key_len);
    if(val && val_len) /* only check it to make code analysis tools happy */
        (void)memcpy(packet->val, val, val_len);

    /* create the socket */
    s=s_socket(AF_INET, SOCK_DGRAM, 0, 0, "cache_transfer: socket");
    if(s==INVALID_SOCKET) {
        str_free(packet);
        return;
    }

    /* val_len was checked above; the fixed cache packet fits Winsock's int. */
    packet_len=packet_header_len+val_len;
    if(sendto(s, (void *)packet,
#ifdef USE_WIN32
            (int)
#endif
            packet_len,
            0, &addr->sa, sockaddr_len(addr))<0) {
        sockerror("cache_transfer: sendto");
        (void)closesocket(s);
        str_free(packet);
        return;
    }

    if(!ret || !ret_len) { /* no response is required */
        (void)closesocket(s);
        str_free(packet);
        return;
    }

    /* Internal sessiond socket: fixed 200ms recvfrom timeout,
     * not a service socket option default. */
    t.tv_sec=0;
    t.tv_usec=200;
    if(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (void *)&t, sizeof t)<0) {
        sockerror("cache_transfer: setsockopt SO_RCVTIMEO");
        (void)closesocket(s);
        str_free(packet);
        return;
    }

    /* retrieve response */
    len=recv(s, (void *)packet, sizeof(CACHE_PACKET), 0);
    (void)closesocket(s);
    if(len<0) {
        int err=get_last_socket_error();

        if(err==S_EWOULDBLOCK || (S_EWOULDBLOCK!=S_EAGAIN && err==S_EAGAIN))
            s_log(LOG_INFO, "cache_transfer: recv timeout");
        else
            sockerror("cache_transfer: recv");
        str_free(packet);
        return;
    }

    /* parse results */
    if((size_t)len<packet_header_len || /* too short */
            packet->version!=1U || /* wrong version */
            safe_memcmp(packet->key, key, key_len)) { /* wrong session id */
        s_log(LOG_DEBUG, "cache_transfer: malformed packet received");
        str_free(packet);
        return;
    }
    if(packet->type!=CACHE_RESP_OK) {
        s_log(LOG_INFO, "cache_transfer: session not found");
        str_free(packet);
        return;
    }
    *ret_len=(size_t)len-packet_header_len;
    *ret=str_alloc(*ret_len);
    s_log(LOG_INFO, "cache_transfer: session found");
    (void)memcpy(*ret, packet->val, *ret_len);
    str_free(packet);
}

/**************************************** informational callback */

NOEXPORT void info_callback(const SSL *ssl, int where, int ret) {
    CLI *c;
    SSL_CTX *ctx, *cache_ctx;
    const char *state_string;
#if OPENSSL_VERSION_NUMBER>=0x10100000L && !defined(LIBRESSL_VERSION_NUMBER)
    OSSL_HANDSHAKE_STATE state=SSL_get_state(ssl);
#else
    int state=SSL_get_state((SSL *)ssl);
#endif

    c=SSL_get_ex_data(ssl, index_ssl_cli);
    if(!c) {
        s_log(LOG_ERR,
            "INTERNAL ERROR: info_callback() called without CLI, state=%x",
            state);
        return;
    }
#if 0
    s_log(LOG_DEBUG, "state=%x", state);
#endif

        /* do not reset the TLS socket after a fatal alert */
    if(where & SSL_CB_ALERT && !strcmp(SSL_alert_type_string(ret), "F"))
        c->fatal_alert=1;

        /* log the client certificate request (if received) */
#ifndef SSL3_ST_CR_CERT_REQ_A
    if(state==TLS_ST_CR_CERT_REQ)
#else
    if(state==SSL3_ST_CR_CERT_REQ_A)
#endif
        print_CA_list("Received trusted client CA",
            SSL_get_client_CA_list(ssl));
#ifndef SSL3_ST_CR_SRVR_DONE_A
    if(state==TLS_ST_CR_SRVR_DONE)
#else
    if(state==SSL3_ST_CR_SRVR_DONE_A)
#endif
        if(!SSL_get_client_CA_list(ssl))
            s_log(LOG_INFO, "Client certificate not requested");

    /* prevent renegotiation DoS attack */
    if((where&SSL_CB_HANDSHAKE_DONE)
            && c->reneg_state==RENEG_INIT) {
        /* first (initial) handshake was completed, remember this,
         * so that further renegotiation attempts can be detected */
        c->reneg_state=RENEG_ESTABLISHED;
    } else if((where&SSL_CB_ACCEPT_LOOP)
            && c->reneg_state==RENEG_ESTABLISHED) {
#if defined(LIBRESSL_VERSION_NUMBER)
        if(state==SSL3_ST_SR_CLNT_HELLO_A) {
#elif !defined(SSL3_ST_SR_CLNT_HELLO_A)
        if(state==TLS_ST_SR_CLNT_HELLO) {
#else
        if(state==SSL3_ST_SR_CLNT_HELLO_A
                || state==SSL23_ST_SR_CLNT_HELLO_A) {
#endif
            /* client hello received after initial handshake,
             * this means renegotiation -> mark it */
            c->reneg_state=RENEG_DETECTED;
        }
    } else {
        /* no renegotiation state transition */
    }

    if(c->opt->log_level<LOG_DEBUG)
        return; /* performance optimization: skip logging debug info */

    if(where & SSL_CB_LOOP) {
        state_string=SSL_state_string_long(ssl);
        if(strcmp(state_string, "unknown state"))
            s_log(LOG_DEBUG, "TLS state (%s): %s",
                (where & SSL_ST_CONNECT) ? "connect" :
                (where & SSL_ST_ACCEPT) ? "accept" :
                "undefined", state_string);
    } else if(where & SSL_CB_ALERT) {
        s_log(LOG_DEBUG, "TLS alert (%s): %s: %s",
            (where & SSL_CB_READ) ? "read" : "write",
            SSL_alert_type_string_long(ret),
            SSL_alert_desc_string_long(ret));
    } else if(where==SSL_CB_HANDSHAKE_DONE) {
        ctx=SSL_get_SSL_CTX(ssl);
        cache_ctx=ctx;
        if(c->opt->option.client) {
            s_log(LOG_DEBUG, "%6ld client connect(s) requested",
                SSL_CTX_sess_connect(ctx));
            s_log(LOG_DEBUG, "%6ld client connect(s) succeeded",
                SSL_CTX_sess_connect_good(ctx));
            s_log(LOG_DEBUG, "%6ld client renegotiation(s) requested",
                SSL_CTX_sess_connect_renegotiate(ctx));
        } else {
#ifdef USE_EARLY_SNI
            if(c->sni_name)
                cache_ctx=c->primary->ctx;
#endif
            s_log(LOG_DEBUG, "%6ld server accept(s) requested",
                SSL_CTX_sess_accept(ctx));
            s_log(LOG_DEBUG, "%6ld server accept(s) succeeded",
                SSL_CTX_sess_accept_good(ctx));
            s_log(LOG_DEBUG, "%6ld server renegotiation(s) requested",
                SSL_CTX_sess_accept_renegotiate(ctx));
        }
        /* according to the source it not only includes internal
           and external session caches, but also session tickets */
        s_log(LOG_DEBUG, "%6ld session reuse(s)",
            SSL_CTX_sess_hits(cache_ctx));
        if(!c->opt->option.client) { /* server session cache stats */
            s_log(LOG_DEBUG, "%6ld internal session cache item(s)",
                SSL_CTX_sess_number(cache_ctx));
            s_log(LOG_DEBUG, "%6ld internal session cache fill-up(s)",
                SSL_CTX_sess_cache_full(cache_ctx));
            s_log(LOG_DEBUG, "%6ld internal session cache miss(es)",
                SSL_CTX_sess_misses(cache_ctx));
            s_log(LOG_DEBUG, "%6ld external session cache hit(s)",
                SSL_CTX_sess_cb_hits(cache_ctx));
            s_log(LOG_DEBUG, "%6ld expired session(s) retrieved",
                SSL_CTX_sess_timeouts(cache_ctx));
        }
    } else {
        /* no additional debug information for this callback event */
    }
}

/**************************************** TLS error reporting */

void ssl_error(CLI *c, const char *txt) { /* OpenSSL error handler */
    char *errors[MAX_ERRORS];
    char *error_string;
    int i, error_count=0;

    error_string=str_alloc(MAX_ERROR_LEN);
    for(i=0; i<MAX_ERRORS; i++) {
        unsigned long err=0;
        const char *file=NULL, *func=NULL, *data=NULL;
        int line=0, flags=0;

#if OPENSSL_VERSION_NUMBER>=0x30000000L
        err=ERR_get_error_all(&file, &line, &func, &data, &flags);
#else
        err=ERR_get_error_line(&file, &line);
#endif
        if(!err) {
            if(txt && i==0) {
                errors[error_count]=
                    str_printf("%s: Peer suddenly disconnected", txt);
                ++error_count;
            }
            break;
        }

        ERR_error_string_n(err, error_string, MAX_ERROR_LEN);
        errors[error_count]=str_printf("%s: %s%s%s:%d: %s%s%s%s%s",
            txt && i==0 ? txt : "error queue",
            func && *func ? func : "",
            func && *func ? "@" : "",
            file, line, error_string,
            flags&ERR_TXT_STRING && data && *data ? ": " : "",
            flags&ERR_TXT_STRING && data && *data ? data : "",
            c && c->accepted_address && i==0 ? ": client " : "",
            c && c->accepted_address && i==0 ? c->accepted_address : "");
        ++error_count;
    }
    str_free(error_string);
    ERR_clear_error();

    while(error_count-->0) {
        s_log(LOG_ERR, "%s", errors[error_count]);
        str_free(errors[error_count]);
    }
}

/**************************************** ciphersuites */
#ifndef OPENSSL_NO_TLS1_3
NOEXPORT char *compare_cipher_lists(STACK_OF(SSL_CIPHER) *list1, STACK_OF(SSL_CIPHER) *list2) {
    char *result=NULL;
    size_t result_len=0;
    int i;

    for(i=0; i<sk_SSL_CIPHER_num(list2); i++) {
        const SSL_CIPHER *cipher2=sk_SSL_CIPHER_value(list2, i);
        const char *cipher2_name=SSL_CIPHER_get_name(cipher2);
        int found=0;

        for(int j=0; j<sk_SSL_CIPHER_num(list1); j++) {
            const SSL_CIPHER *cipher1=sk_SSL_CIPHER_value(list1, j);
            const char *cipher1_name=SSL_CIPHER_get_name(cipher1);

            if(!strcmp(cipher2_name, cipher1_name)) {
                found=1;
                break;
            }
        }
        if(!found) {
            size_t name_len=strlen(cipher2_name);

            result=str_realloc(result,
                result_len+name_len+2U); /* +2 for ':' and '\0' */
            if(result_len==0U) {
                (void)strcpy(result, cipher2_name);
            } else {
                (void)strcat(result, ":");
                (void)strcat(result, cipher2_name);
            }
            result_len+=name_len+1U; /* +1 for ':' */
        }
    }
    return result;
}

NOEXPORT char *get_tls13_cipher_list(STACK_OF(SSL_CIPHER) *list) {
    char *result=NULL;
    size_t result_len=0;
    int i;

    for(i=0; i<sk_SSL_CIPHER_num(list); i++) {
        const SSL_CIPHER *cipher=sk_SSL_CIPHER_value(list, i);

        if(!strcmp(SSL_CIPHER_get_version(cipher), "TLSv1.3")) {
            const char *cipher_name=SSL_CIPHER_get_name(cipher);
            size_t name_len=strlen(cipher_name);

            result=str_realloc(result,
                result_len+name_len+2U); /* +2 for ':' and '\0' */
            if(result_len==0U) {
                (void)strcpy(result, cipher_name);
            } else {
                (void)strcat(result, ":");
                (void)strcat(result, cipher_name);
            }
            result_len+=name_len+1U; /* +1 for ':' */
        }
    }
    return result;
}
#endif /* TLS 1.3 */
/* end of ctx.c */
