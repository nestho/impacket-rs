//! `impacket-ldap`: Active Directory LDAP / LDAPS query engine, RFC 4511 ASN.1 BER message codec,
//! and `[MS-DTYP]` Section 2.4.6 Security Descriptor / ACL parser.

pub mod ad_infra_audit;
pub mod ad_sec_audit;
pub mod addcomputer;
pub mod asn1;
pub mod audit;
pub mod bloodhound;
pub mod client;
pub mod dacledit;
pub mod delegation;
pub mod dmsa;
pub mod dnsp;
pub mod keycredential;
pub mod rbcd;
pub mod security_descriptor;
pub mod shell;

pub use ad_sec_audit::{
    audit_ds_heuristics, audit_fake_password_change, audit_msa_spn_hijack, audit_pre_win2k_group,
    audit_privileged_acl, parse_repl_metadata_unix_time, AclEntrySummary, AdSecFinding,
    AdSecSeverity, MsaLinkRecord,
};
pub use addcomputer::{add_computer, build_computer_attributes, generate_computer_password};
pub use asn1::{
    filter_and, filter_equality, filter_equality_bytes, filter_not, filter_or, filter_present,
    op_tag, result_code, unescape_ldap_filter_value, AttributeModification, BindAuth,
    LdapAttribute, LdapControl, LdapMessage, ModifyOperation, ProtocolOp, SearchScope,
    CONTROL_PAGED_RESULTS,
};
pub use audit::{
    audit_domain_security, AdminCountAccount, AsrepRoastableAccount, DomainSecurityReport,
    KerberoastableAccount, WeakAccountPolicyFinding,
};
pub use bloodhound::{
    collect_bloodhound_data, BloodHoundAce, BloodHoundComputer, BloodHoundDomain, BloodHoundDump,
    BloodHoundGroup, BloodHoundGroupMember, BloodHoundTrust, BloodHoundUser,
};
pub use client::{read_ldap_message, LdapClient, LdapEntry};
pub use dacledit::{grant_right, read_dacl, revoke_rights, write_dacl, DaclRight};
pub use delegation::{find_delegation, DelegationRecord, DelegationType};
pub use dmsa::{
    add_dmsa, build_dmsa_attributes, build_dmsa_membership_sd, delete_dmsa,
    is_excluded_admin_sid, modify_dmsa_predecessor, resolve_well_known_sid, scan_vulnerable_ous,
    VulnerableOu, ATTR_GROUP_MSA_MEMBERSHIP, ATTR_MANAGED_ACCOUNT_PRECEDED_BY_LINK,
    DMSA_SCHEMA_GUID_STR,
};
pub use dnsp::{
    add_dns_node, decode_dns_rpc_name, delete_dns_node, encode_dns_rpc_name,
    format_dns_record_data, list_dns_zones, modify_dns_node, query_dns_node,
    resolve_dns_partitions, tombstone_dns_node, DnsNodeResult, DnsRecordData, DnsRecordType,
    DnsRpcRecord, DNS_RPC_FLAG_AGING_ON, DNS_RPC_RECORD_VERSION, RANK_CACHE_BIT, RANK_ROOT_HINT,
    RANK_ZONE, RANK_ZONE_FILE,
};
pub use rbcd::{
    build_rbcd_security_descriptor, flush_rbcd, parse_rbcd_allowed_sids, read_rbcd, write_rbcd,
    RBCD_ATTR_NAME,
};
pub use keycredential::{
    add_shadow_credential, clear_shadow_credentials, read_shadow_credentials,
    remove_shadow_credential, BcryptRsaPublicKey, DnBinary, KeyCredentialEntry,
    KeyCredentialLinkBlob, BCRYPT_RSAPUBLIC_MAGIC, IDENTIFIER_DEVICE_ID, IDENTIFIER_KEY_ID,
    IDENTIFIER_KEY_MATERIAL, IDENTIFIER_KEY_USAGE, KEY_CREDENTIAL_LINK_ATTR, KEY_SOURCE_AD,
    KEY_USAGE_NGC,
};
pub use security_descriptor::{
    access_mask, ace_flags, ace_type, control_flags, Ace, Acl, SecurityDescriptor,
};
pub use shell::{parse_command_tokens, LdapShellSession, LDAP_MATCHING_RULE_IN_CHAIN};
