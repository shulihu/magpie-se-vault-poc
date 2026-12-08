#ifndef SE_BRIDGE_H
#define SE_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

// Returns 1 if SecureEnclave is available on this hardware, 0 otherwise.
int magpie_se_is_available(void);

// Creates a new SecureEnclave.MLKEM1024.PrivateKey (silent, AfterFirstUnlockThisDeviceOnly),
// encapsulates a 32-byte symmetric key, stores [version=1 || 1568B capsule || key.dataRepresentation]
// in the Data Protection Keychain, and writes the 32-byte shared secret to out_key32.
// On failure, returns non-zero and writes a UTF-8 message into err_buf.
int magpie_se_create_and_store(const char *service, const char *account,
                               uint8_t *out_key32, char *err_buf, size_t err_len);

// Reads the Data Protection Keychain record with UI strictly disallowed,
// restores the SecureEnclave.MLKEM1024.PrivateKey with interactionNotAllowed=true,
// and decapsulates the 32-byte symmetric key inside the Secure Enclave into out_key32.
// Returns 0 on success, -2 if item not found, or other non-zero on error.
int magpie_se_load_and_decapsulate(const char *service, const char *account,
                                   uint8_t *out_key32, size_t *out_record_len,
                                   char *err_buf, size_t err_len);

// Deletes the Data Protection Keychain record. Returns 0 on success (including not found).
int magpie_se_delete_item(const char *service, const char *account,
                          char *err_buf, size_t err_len);

#endif
