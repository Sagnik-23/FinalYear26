using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

// PE Guardian — Read-Only Windows Authenticode Signature Inspector (Stage B)
// - Uses WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2) with strict offline cache-only flags.
// - Never executes, loads, or modifies the target PE file.
// - Separates signature presence, cryptographic integrity, chain trust, revocation, and timestamps.
// - Always emits a single JSON object to stdout.
namespace PeGuardianSigCheck
{
    internal static class NativeMethods
    {
        public static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

        public const uint WTD_UI_NONE = 2;
        public const uint WTD_REVOKE_NONE = 0;
        public const uint WTD_REVOKE_WHOLECHAIN = 1;
        public const uint WTD_CHOICE_FILE = 1;
        public const uint WTD_STATEACTION_VERIFY = 1;
        public const uint WTD_STATEACTION_CLOSE = 2;
        public const uint WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x00000080;
        public const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
        public const uint WTD_UICONTEXT_EXECUTE = 0;

        // WinVerifyTrust HRESULTs
        public const int ERROR_SUCCESS = 0x00000000;
        public const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
        public const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);
        public const int TRUST_E_SUBJECT_NOT_TRUSTED = unchecked((int)0x800B0004);
        public const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
        public const int TRUST_E_TIME_STAMP = unchecked((int)0x80096005);
        public const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
        public const int CERT_E_EXPIRED = unchecked((int)0x800B0101);
        public const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
        public const int CERT_E_CHAINING = unchecked((int)0x800B010A);
        public const int CERT_E_REVOKED = unchecked((int)0x800B010C);
        public const int CERT_E_REVOCATION_FAILURE = unchecked((int)0x800B010E);
        public const int CRYPT_E_REVOCATION_OFFLINE = unchecked((int)0x80092013);
        public const int CRYPT_E_NO_REVOCATION_CHECK = unchecked((int)0x80092012);
        public const int CRYPT_E_FILE_ERROR = unchecked((int)0x80092003);

        // CERT_TRUST_STATUS.dwErrorStatus bits
        public const uint CERT_TRUST_REVOCATION_STATUS_UNKNOWN = 0x00000040;
        public const uint CERT_TRUST_IS_OFFLINE_REVOCATION = 0x01000000;
        public const uint CERT_TRUST_IS_REVOKED = 0x00000004;

        // CryptQueryObject constants
        public const uint CERT_QUERY_OBJECT_FILE = 0x00000001;
        public const uint CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 0x00000400;
        public const uint CERT_QUERY_FORMAT_FLAG_BINARY = 0x00000002;
        public const uint CMSG_SIGNER_INFO_PARAM = 6;
        public const uint CMSG_SIGNER_UNAUTH_ATTR_PARAM = 10; // wincrypt.h: CMSG_SIGNER_UNAUTH_ATTR_PARAM = 10 (11 is CMSG_CERT_COUNT_PARAM)

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CRYPT_PROVIDER_DATA
        {
            public uint cbStruct;
            public IntPtr pWintrustData;
            public int fOpenedFile;
            public IntPtr hWndParent;
            public IntPtr pgActionID;
            public IntPtr hProv;
            public uint dwError;
            public uint dwRegSecuritySettings;
            public uint dwRegPolicySettings;
            public IntPtr psPfns;
            public uint cdwTrustStepErrors;
            public IntPtr padwTrustStepErrors;
            public uint chStores;
            public IntPtr pahStores;
            public uint dwEncoding;
            public IntPtr hMsg;
            public uint csSigners;
            public IntPtr pasSigners;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CRYPT_PROVIDER_SGNR
        {
            public uint cbStruct;
            public System.Runtime.InteropServices.ComTypes.FILETIME sftVerifyAsOf;
            public uint csCertChain;
            public IntPtr pasCertChain;
            public uint dwSignerType;
            public IntPtr psSigner;
            public uint dwError;
            public uint csCounterSigners;
            public IntPtr pasCounterSigners;
            public IntPtr pChainContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CRYPT_PROVIDER_CERT
        {
            public uint cbStruct;
            public IntPtr pCert;
            public int fCommercial;
            public int fTrustedRoot;
            public int fSelfSigned;
            public int fTestCert;
            public uint dwRevokedReason;
            public uint dwConfidence;
            public uint dwError;
            public IntPtr pTrustListContext;
            public int fTrustListSignerCert;
            public IntPtr pCtlContext;
            public uint dwCtlError;
            public int fIsCyclic;
            public IntPtr pChainElement;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_TRUST_STATUS
        {
            public uint dwErrorStatus;
            public uint dwInfoStatus;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CERT_CHAIN_ELEMENT
        {
            public uint cbSize;
            public IntPtr pCertContext;
            public CERT_TRUST_STATUS TrustStatus;
            public IntPtr pRevocationInfo;
            public IntPtr pIssuanceUsage;
            public IntPtr pApplicationUsage;
            public IntPtr pwszExtendedErrorInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CRYPT_ATTRIBUTES
        {
            public uint cAttr;
            public IntPtr rgAttr;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct CRYPT_ATTRIBUTE
        {
            public IntPtr pszObjId;
            public uint cValue;
            public IntPtr rgValue;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
        public static extern int WinVerifyTrust(
            IntPtr hwnd,
            [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
            ref WINTRUST_DATA pWVTData);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        public static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool CryptQueryObject(
            uint dwObjectType,
            [MarshalAs(UnmanagedType.LPWStr)] string pvObject,
            uint dwExpectedContentTypeFlags,
            uint dwExpectedFormatTypeFlags,
            uint dwFlags,
            out uint pdwMsgAndCertEncodingType,
            out uint pdwContentType,
            out uint pdwFormatType,
            out IntPtr phCertStore,
            out IntPtr phMsg,
            out IntPtr ppvContext);

        [DllImport("crypt32.dll", SetLastError = true)]
        public static extern bool CryptMsgGetParam(
            IntPtr hCryptMsg,
            uint dwParamType,
            uint dwIndex,
            IntPtr pvData,
            ref uint pcbData);

        [DllImport("crypt32.dll", SetLastError = true)]
        public static extern bool CryptMsgClose(IntPtr hCryptMsg);

        [DllImport("crypt32.dll", SetLastError = true)]
        public static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

        [DllImport("crypt32.dll", SetLastError = true)]
        public static extern IntPtr CertEnumCertificatesInStore(IntPtr hCertStore, IntPtr pPrevCertContext);

        [DllImport("crypt32.dll", SetLastError = true)]
        public static extern bool CertFreeCertificateContext(IntPtr pCertContext);
    }

    internal sealed class InspectionResult
    {
        public bool signaturePresent;
        public string cryptographicStatus = "incomplete";
        public string trustStatus = "unknown";
        public string publisherName;
        public string certificateSubject;
        public string certificateIssuer;
        public string certificateThumbprint;
        public string validFrom;
        public string validTo;
        public bool timestampPresent;
        public string timestampStatus = "absent";
        public string revocationStatus = "not_applicable";
        public string verificationMethod = "winverifytrust-cryptquery-v1";
        public List<string> verificationErrors = new List<string>();
        public List<string> warnings = new List<string>();
    }

    internal struct PassOutcome
    {
        public int hresult;
        public bool hasSigner;
        public string subject;
        public string issuer;
        public string publisher;
        public string thumbprint;
        public string validFrom;
        public string validTo;
        public bool timestampPresent;
        public bool counterSignerValid;
        public bool counterSignerPresentAndInvalid;
        public bool chainRevocationVerified;
        public bool chainRevocationUnknown;
        public bool chainRevoked;
    }

    internal static class Program
    {
        private static readonly string[] TIMESTAMP_OIDS = new string[]
        {
            "1.2.840.113549.1.9.6",       // Authenticode countersignature
            "1.3.6.1.4.1.311.3.3.1",      // RFC 3161 MS timestamp
            "1.2.840.113549.1.9.16.2.14", // RFC 3161 signature-time-stamp
        };

        private static int Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            InspectionResult result = new InspectionResult();

            if (args == null || args.Length != 1 || string.IsNullOrWhiteSpace(args[0]))
            {
                result.cryptographicStatus = "error";
                result.verificationErrors.Add("Expected exactly one file path argument.");
                Console.Write(Serialize(result));
                return 0;
            }

            string targetPath = args[0];
            try
            {
                if (!File.Exists(targetPath))
                {
                    result.cryptographicStatus = "error";
                    result.verificationErrors.Add("Target file does not exist or is inaccessible.");
                    Console.Write(Serialize(result));
                    return 0;
                }

                // Read embedded PKCS#7 metadata safely using CryptQueryObject first
                bool hasEmbeddedCert = false;
                bool embeddedHasTimestamp = false;
                string fallbackSubject = null, fallbackIssuer = null, fallbackPublisher = null;
                string fallbackThumb = null, fallbackFrom = null, fallbackTo = null;
                ReadEmbeddedMetadata(
                    targetPath,
                    out hasEmbeddedCert,
                    out embeddedHasTimestamp,
                    out fallbackSubject,
                    out fallbackIssuer,
                    out fallbackPublisher,
                    out fallbackThumb,
                    out fallbackFrom,
                    out fallbackTo
                );

                // Open target file strictly read-only to reduce TOCTOU risk
                using (FileStream fs = new FileStream(
                    targetPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read | FileShare.Delete))
                {
                    IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();

                    // Pass 1: Whole-chain offline cache-only verification
                    uint provFlags = NativeMethods.WTD_CACHE_ONLY_URL_RETRIEVAL
                        | NativeMethods.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
                    PassOutcome pass1 = RunWinVerifyTrustPass(
                        targetPath,
                        hFile,
                        NativeMethods.WTD_REVOKE_WHOLECHAIN,
                        provFlags
                    );

                    bool isNoSignature = pass1.hresult == NativeMethods.TRUST_E_NOSIGNATURE;
                    if (isNoSignature && !hasEmbeddedCert)
                    {
                        result.signaturePresent = false;
                        result.cryptographicStatus = "not_signed";
                        result.trustStatus = "not_applicable";
                        result.revocationStatus = "not_applicable";
                        result.timestampPresent = false;
                        result.timestampStatus = "absent";
                        Console.Write(Serialize(result));
                        return 0;
                    }

                    result.signaturePresent = true;
                    ApplyMetadata(
                        result,
                        pass1,
                        fallbackSubject,
                        fallbackIssuer,
                        fallbackPublisher,
                        fallbackThumb,
                        fallbackFrom,
                        fallbackTo
                    );
                    result.timestampPresent = pass1.timestampPresent || embeddedHasTimestamp;

                    if (pass1.hresult == NativeMethods.ERROR_SUCCESS)
                    {
                        result.cryptographicStatus = "valid";
                        result.trustStatus = "trusted";

                        // Only report cache_checked_valid when every non-root chain element
                        // demonstrates completed revocation verification (never assume from ERROR_SUCCESS alone).
                        if (pass1.chainRevoked)
                        {
                            result.revocationStatus = "revoked";
                            result.trustStatus = "revoked";
                        }
                        else if (pass1.chainRevocationVerified && !pass1.chainRevocationUnknown)
                        {
                            result.revocationStatus = "cache_checked_valid";
                        }
                        else
                        {
                            result.revocationStatus = "unavailable";
                            result.warnings.Add("Offline verification succeeded, but cached revocation status could not be confirmed for every non-root certificate in the chain.");
                        }

                        if (result.timestampPresent)
                        {
                            if (pass1.counterSignerValid)
                                result.timestampStatus = "present_valid";
                            else if (pass1.counterSignerPresentAndInvalid)
                                result.timestampStatus = "present_invalid";
                            else
                                result.timestampStatus = "present_unverified";
                        }
                        else
                        {
                            result.timestampStatus = "absent";
                        }
                    }
                    else if (pass1.hresult == NativeMethods.TRUST_E_BAD_DIGEST)
                    {
                        result.cryptographicStatus = "invalid_or_modified";
                        result.trustStatus = "unknown";
                        result.revocationStatus = "unavailable";
                        result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                        result.verificationErrors.Add("Authenticode digest mismatch (TRUST_E_BAD_DIGEST): file contents or signature appear modified.");
                    }
                    else if (pass1.hresult == NativeMethods.TRUST_E_TIME_STAMP)
                    {
                        result.cryptographicStatus = "incomplete";
                        result.trustStatus = "unknown";
                        result.revocationStatus = "unavailable";
                        result.timestampStatus = "present_invalid";
                        result.verificationErrors.Add("Authenticode timestamp failed verification (TRUST_E_TIME_STAMP).");
                    }
                    else if (pass1.hresult == NativeMethods.CERT_E_REVOKED)
                    {
                        result.cryptographicStatus = "incomplete";
                        result.trustStatus = "revoked";
                        result.revocationStatus = "revoked";
                        result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                        result.verificationErrors.Add("Signer certificate is revoked according to cached revocation data (CERT_E_REVOKED).");
                    }
                    else if (pass1.hresult == NativeMethods.CERT_E_EXPIRED)
                    {
                        result.cryptographicStatus = "incomplete";
                        result.trustStatus = "expired";
                        result.revocationStatus = "unavailable";
                        result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                        result.warnings.Add("Signer certificate is expired (CERT_E_EXPIRED). Expiration does not establish cryptographic invalidity.");
                    }
                    else if (pass1.hresult == NativeMethods.CERT_E_UNTRUSTEDROOT
                        || pass1.hresult == NativeMethods.CERT_E_CHAINING
                        || pass1.hresult == NativeMethods.TRUST_E_EXPLICIT_DISTRUST
                        || pass1.hresult == NativeMethods.TRUST_E_SUBJECT_NOT_TRUSTED)
                    {
                        result.cryptographicStatus = "incomplete";
                        result.trustStatus = "untrusted_chain";
                        result.revocationStatus = "unavailable";
                        result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                        result.warnings.Add(string.Format("Certificate chain is not trusted by Windows policy (0x{0:X8}).", pass1.hresult));
                    }
                    else if (pass1.hresult == NativeMethods.CERT_E_REVOCATION_FAILURE
                        || pass1.hresult == NativeMethods.CRYPT_E_REVOCATION_OFFLINE
                        || pass1.hresult == NativeMethods.CRYPT_E_NO_REVOCATION_CHECK)
                    {
                        // Pass 2: diagnostic offline pass with revocation disabled ONLY to separate
                        // offline CRL/OCSP absence from signature/chain failure.
                        result.revocationStatus = "unavailable";
                        result.warnings.Add("Cached revocation data was unavailable offline; ran secondary offline check with revocation disabled.");

                        PassOutcome pass2 = RunWinVerifyTrustPass(
                            targetPath,
                            hFile,
                            NativeMethods.WTD_REVOKE_NONE,
                            NativeMethods.WTD_CACHE_ONLY_URL_RETRIEVAL
                        );

                        if (pass2.hresult == NativeMethods.ERROR_SUCCESS)
                        {
                            result.cryptographicStatus = "valid";
                            result.trustStatus = "trusted";
                            result.timestampStatus = result.timestampPresent
                                ? (pass2.counterSignerValid ? "present_valid" : "present_unverified")
                                : "absent";
                        }
                        else if (pass2.hresult == NativeMethods.TRUST_E_BAD_DIGEST)
                        {
                            result.cryptographicStatus = "invalid_or_modified";
                            result.trustStatus = "unknown";
                            result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                            result.verificationErrors.Add("Authenticode digest mismatch (TRUST_E_BAD_DIGEST).");
                        }
                        else if (pass2.hresult == NativeMethods.CERT_E_EXPIRED)
                        {
                            result.cryptographicStatus = "incomplete";
                            result.trustStatus = "expired";
                            result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                            result.warnings.Add("Signer certificate is expired (CERT_E_EXPIRED).");
                        }
                        else if (pass2.hresult == NativeMethods.CERT_E_UNTRUSTEDROOT
                            || pass2.hresult == NativeMethods.CERT_E_CHAINING
                            || pass2.hresult == NativeMethods.TRUST_E_EXPLICIT_DISTRUST)
                        {
                            result.cryptographicStatus = "incomplete";
                            result.trustStatus = "untrusted_chain";
                            result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                            result.warnings.Add(string.Format("Certificate chain is not trusted (0x{0:X8}).", pass2.hresult));
                        }
                        else
                        {
                            result.cryptographicStatus = "incomplete";
                            result.trustStatus = "unknown";
                            result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                            result.verificationErrors.Add(string.Format("Secondary offline verification returned 0x{0:X8}.", pass2.hresult));
                        }
                    }
                    else if (pass1.hresult == NativeMethods.TRUST_E_NOSIGNATURE && hasEmbeddedCert)
                    {
                        result.cryptographicStatus = "incomplete";
                        result.trustStatus = "unknown";
                        result.revocationStatus = "unavailable";
                        result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                        result.warnings.Add("Embedded certificate metadata found, but WinVerifyTrust returned TRUST_E_NOSIGNATURE.");
                    }
                    else
                    {
                        result.cryptographicStatus = "error";
                        result.trustStatus = "unknown";
                        result.revocationStatus = "unavailable";
                        result.timestampStatus = result.timestampPresent ? "present_unverified" : "absent";
                        result.verificationErrors.Add(string.Format("WinVerifyTrust returned 0x{0:X8}.", pass1.hresult));
                    }
                }
            }
            catch (Exception ex)
            {
                result.cryptographicStatus = "error";
                result.trustStatus = "unknown";
                result.revocationStatus = "unavailable";
                result.verificationErrors.Add("Helper exception: " + ex.Message);
            }

            Console.Write(Serialize(result));
            return 0;
        }

        private static PassOutcome RunWinVerifyTrustPass(
            string filePath,
            IntPtr hFile,
            uint revocationChecks,
            uint provFlags)
        {
            PassOutcome outcome = new PassOutcome();
            IntPtr fileInfoPtr = IntPtr.Zero;
            NativeMethods.WINTRUST_DATA data = new NativeMethods.WINTRUST_DATA();

            try
            {
                NativeMethods.WINTRUST_FILE_INFO fileInfo = new NativeMethods.WINTRUST_FILE_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(NativeMethods.WINTRUST_FILE_INFO)),
                    pcwszFilePath = filePath,
                    hFile = hFile,
                    pgKnownSubject = IntPtr.Zero
                };

                fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(NativeMethods.WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                data = new NativeMethods.WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(NativeMethods.WINTRUST_DATA)),
                    pPolicyCallbackData = IntPtr.Zero,
                    pSIPClientData = IntPtr.Zero,
                    dwUIChoice = NativeMethods.WTD_UI_NONE,
                    fdwRevocationChecks = revocationChecks,
                    dwUnionChoice = NativeMethods.WTD_CHOICE_FILE,
                    pFile = fileInfoPtr,
                    dwStateAction = NativeMethods.WTD_STATEACTION_VERIFY,
                    hWVTStateData = IntPtr.Zero,
                    pwszURLReference = null,
                    dwProvFlags = provFlags,
                    dwUIContext = NativeMethods.WTD_UICONTEXT_EXECUTE,
                    pSignatureSettings = IntPtr.Zero
                };

                outcome.hresult = NativeMethods.WinVerifyTrust(
                    IntPtr.Zero,
                    NativeMethods.WINTRUST_ACTION_GENERIC_VERIFY_V2,
                    ref data
                );

                if (data.hWVTStateData != IntPtr.Zero)
                {
                    InspectStateData(data.hWVTStateData, ref outcome);
                }
            }
            finally
            {
                if (data.hWVTStateData != IntPtr.Zero)
                {
                    data.dwStateAction = NativeMethods.WTD_STATEACTION_CLOSE;
                    NativeMethods.WinVerifyTrust(
                        IntPtr.Zero,
                        NativeMethods.WINTRUST_ACTION_GENERIC_VERIFY_V2,
                        ref data
                    );
                }
                if (fileInfoPtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure(fileInfoPtr, typeof(NativeMethods.WINTRUST_FILE_INFO));
                    Marshal.FreeCoTaskMem(fileInfoPtr);
                }
            }

            return outcome;
        }

        private static void InspectStateData(IntPtr hStateData, ref PassOutcome outcome)
        {
            IntPtr pProvData = NativeMethods.WTHelperProvDataFromStateData(hStateData);
            if (pProvData == IntPtr.Zero) return;

            NativeMethods.CRYPT_PROVIDER_DATA provData =
                (NativeMethods.CRYPT_PROVIDER_DATA)Marshal.PtrToStructure(
                    pProvData, typeof(NativeMethods.CRYPT_PROVIDER_DATA));

            if (provData.csSigners == 0 || provData.pasSigners == IntPtr.Zero) return;

            NativeMethods.CRYPT_PROVIDER_SGNR sgnr =
                (NativeMethods.CRYPT_PROVIDER_SGNR)Marshal.PtrToStructure(
                    provData.pasSigners, typeof(NativeMethods.CRYPT_PROVIDER_SGNR));

            outcome.hasSigner = true;

            if (sgnr.csCounterSigners > 0 && sgnr.pasCounterSigners != IntPtr.Zero)
            {
                outcome.timestampPresent = true;
                NativeMethods.CRYPT_PROVIDER_SGNR counter =
                    (NativeMethods.CRYPT_PROVIDER_SGNR)Marshal.PtrToStructure(
                        sgnr.pasCounterSigners, typeof(NativeMethods.CRYPT_PROVIDER_SGNR));
                if (counter.dwError == 0 && outcome.hresult == NativeMethods.ERROR_SUCCESS)
                    outcome.counterSignerValid = true;
                else if (counter.dwError != 0)
                    outcome.counterSignerPresentAndInvalid = true;
            }

            if (sgnr.csCertChain == 0 || sgnr.pasCertChain == IntPtr.Zero) return;

            int certSize = Marshal.SizeOf(typeof(NativeMethods.CRYPT_PROVIDER_CERT));
            int nonRootCount = 0;
            int nonRootVerified = 0;

            for (uint i = 0; i < sgnr.csCertChain; i++)
            {
                IntPtr pItem = new IntPtr(sgnr.pasCertChain.ToInt64() + (long)i * certSize);
                NativeMethods.CRYPT_PROVIDER_CERT cpCert =
                    (NativeMethods.CRYPT_PROVIDER_CERT)Marshal.PtrToStructure(
                        pItem, typeof(NativeMethods.CRYPT_PROVIDER_CERT));

                if (i == 0 && cpCert.pCert != IntPtr.Zero)
                {
                    using (X509Certificate2 cert = new X509Certificate2(cpCert.pCert))
                    {
                        outcome.subject = cert.Subject;
                        outcome.issuer = cert.Issuer;
                        outcome.publisher = cert.GetNameInfo(X509NameType.SimpleName, false);
                        outcome.thumbprint = cert.Thumbprint;
                        outcome.validFrom = cert.NotBefore.ToUniversalTime().ToString("o");
                        outcome.validTo = cert.NotAfter.ToUniversalTime().ToString("o");
                    }
                }

                // Skip root / self-signed cert when assessing chain revocation completeness
                if (cpCert.fTrustedRoot != 0 || cpCert.fSelfSigned != 0) continue;

                nonRootCount++;
                if (cpCert.pChainElement != IntPtr.Zero)
                {
                    NativeMethods.CERT_CHAIN_ELEMENT elem =
                        (NativeMethods.CERT_CHAIN_ELEMENT)Marshal.PtrToStructure(
                            cpCert.pChainElement, typeof(NativeMethods.CERT_CHAIN_ELEMENT));
                    uint errStatus = elem.TrustStatus.dwErrorStatus;
                    if ((errStatus & NativeMethods.CERT_TRUST_IS_REVOKED) != 0)
                    {
                        outcome.chainRevoked = true;
                    }
                    else if ((errStatus & NativeMethods.CERT_TRUST_REVOCATION_STATUS_UNKNOWN) != 0
                        || (errStatus & NativeMethods.CERT_TRUST_IS_OFFLINE_REVOCATION) != 0)
                    {
                        outcome.chainRevocationUnknown = true;
                    }
                    else
                    {
                        nonRootVerified++;
                    }
                }
                else
                {
                    outcome.chainRevocationUnknown = true;
                }
            }

            outcome.chainRevocationVerified = (nonRootCount > 0 && nonRootVerified == nonRootCount && !outcome.chainRevocationUnknown);
        }

        private static void ReadEmbeddedMetadata(
            string filePath,
            out bool hasEmbeddedCert,
            out bool hasTimestampAttr,
            out string subject,
            out string issuer,
            out string publisher,
            out string thumbprint,
            out string validFrom,
            out string validTo)
        {
            hasEmbeddedCert = false;
            hasTimestampAttr = false;
            subject = null;
            issuer = null;
            publisher = null;
            thumbprint = null;
            validFrom = null;
            validTo = null;

            uint encoding, contentType, formatType;
            IntPtr hStore = IntPtr.Zero;
            IntPtr hMsg = IntPtr.Zero;
            IntPtr ppvContext = IntPtr.Zero;

            bool ok = NativeMethods.CryptQueryObject(
                NativeMethods.CERT_QUERY_OBJECT_FILE,
                filePath,
                NativeMethods.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                NativeMethods.CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                out encoding,
                out contentType,
                out formatType,
                out hStore,
                out hMsg,
                out ppvContext
            );

            if (!ok) return;

            try
            {
                if (hStore != IntPtr.Zero)
                {
                    IntPtr pCert = NativeMethods.CertEnumCertificatesInStore(hStore, IntPtr.Zero);
                    if (pCert != IntPtr.Zero)
                    {
                        try
                        {
                            hasEmbeddedCert = true;
                            using (X509Certificate2 cert = new X509Certificate2(pCert))
                            {
                                subject = cert.Subject;
                                issuer = cert.Issuer;
                                publisher = cert.GetNameInfo(X509NameType.SimpleName, false);
                                thumbprint = cert.Thumbprint;
                                validFrom = cert.NotBefore.ToUniversalTime().ToString("o");
                                validTo = cert.NotAfter.ToUniversalTime().ToString("o");
                            }
                        }
                        finally
                        {
                            NativeMethods.CertFreeCertificateContext(pCert);
                        }
                    }
                }

                if (hMsg != IntPtr.Zero)
                {
                    uint cbAttr = 0;
                    int minAttrsSize = Marshal.SizeOf(typeof(NativeMethods.CRYPT_ATTRIBUTES));
                    if (NativeMethods.CryptMsgGetParam(
                        hMsg, NativeMethods.CMSG_SIGNER_UNAUTH_ATTR_PARAM, 0, IntPtr.Zero, ref cbAttr)
                        && cbAttr >= (uint)minAttrsSize)
                    {
                        IntPtr pBuf = Marshal.AllocHGlobal((int)cbAttr);
                        try
                        {
                            if (NativeMethods.CryptMsgGetParam(
                                hMsg, NativeMethods.CMSG_SIGNER_UNAUTH_ATTR_PARAM, 0, pBuf, ref cbAttr))
                            {
                                NativeMethods.CRYPT_ATTRIBUTES attrs =
                                    (NativeMethods.CRYPT_ATTRIBUTES)Marshal.PtrToStructure(
                                        pBuf, typeof(NativeMethods.CRYPT_ATTRIBUTES));
                                int attrSize = Marshal.SizeOf(typeof(NativeMethods.CRYPT_ATTRIBUTE));
                                if (attrs.rgAttr != IntPtr.Zero && attrs.cAttr > 0 && attrs.cAttr <= 128)
                                {
                                    for (uint i = 0; i < attrs.cAttr; i++)
                                    {
                                        IntPtr pAttr = new IntPtr(attrs.rgAttr.ToInt64() + (long)i * attrSize);
                                        NativeMethods.CRYPT_ATTRIBUTE attr =
                                            (NativeMethods.CRYPT_ATTRIBUTE)Marshal.PtrToStructure(
                                                pAttr, typeof(NativeMethods.CRYPT_ATTRIBUTE));
                                        if (attr.pszObjId == IntPtr.Zero) continue;
                                        string oid = Marshal.PtrToStringAnsi(attr.pszObjId);
                                        if (Array.IndexOf(TIMESTAMP_OIDS, oid) >= 0)
                                        {
                                            hasTimestampAttr = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(pBuf);
                        }
                    }
                }
            }
            finally
            {
                if (hMsg != IntPtr.Zero) NativeMethods.CryptMsgClose(hMsg);
                if (hStore != IntPtr.Zero) NativeMethods.CertCloseStore(hStore, 0);
            }
        }

        private static void ApplyMetadata(
            InspectionResult r,
            PassOutcome p,
            string fbSubject,
            string fbIssuer,
            string fbPublisher,
            string fbThumb,
            string fbFrom,
            string fbTo)
        {
            r.certificateSubject = p.subject ?? fbSubject;
            r.certificateIssuer = p.issuer ?? fbIssuer;
            r.publisherName = p.publisher ?? fbPublisher;
            r.certificateThumbprint = p.thumbprint ?? fbThumb;
            r.validFrom = p.validFrom ?? fbFrom;
            r.validTo = p.validTo ?? fbTo;
        }

        private static string Escape(string s)
        {
            if (s == null) return "null";
            StringBuilder sb = new StringBuilder(s.Length + 2);
            sb.Append('"');
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c);
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }

        private static string StringArray(List<string> items)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append('[');
            for (int i = 0; i < items.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(Escape(items[i]));
            }
            sb.Append(']');
            return sb.ToString();
        }

        private static string Serialize(InspectionResult r)
        {
            return "{"
                + "\"signaturePresent\":" + (r.signaturePresent ? "true" : "false") + ","
                + "\"cryptographicStatus\":" + Escape(r.cryptographicStatus) + ","
                + "\"trustStatus\":" + Escape(r.trustStatus) + ","
                + "\"publisherName\":" + Escape(r.publisherName) + ","
                + "\"certificateSubject\":" + Escape(r.certificateSubject) + ","
                + "\"certificateIssuer\":" + Escape(r.certificateIssuer) + ","
                + "\"certificateThumbprint\":" + Escape(r.certificateThumbprint) + ","
                + "\"validFrom\":" + Escape(r.validFrom) + ","
                + "\"validTo\":" + Escape(r.validTo) + ","
                + "\"timestampPresent\":" + (r.timestampPresent ? "true" : "false") + ","
                + "\"timestampStatus\":" + Escape(r.timestampStatus) + ","
                + "\"revocationStatus\":" + Escape(r.revocationStatus) + ","
                + "\"verificationMethod\":" + Escape(r.verificationMethod) + ","
                + "\"verificationErrors\":" + StringArray(r.verificationErrors) + ","
                + "\"warnings\":" + StringArray(r.warnings)
                + "}";
        }
    }
}
