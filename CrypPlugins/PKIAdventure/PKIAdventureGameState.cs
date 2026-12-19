using System;
using System.Collections.Generic;

namespace CrypTool.Plugins.PKIAdventure
{
    public enum PKIAdventureStage
    {
        KeyGen,
        Csr,
        Ra,
        Ca,
        Verify,
        Revoke,
        Complete
    }

    public sealed class PKIAdventureGameState
    {
        private readonly HashSet<PKIAdventureStage> completedStages =
            new HashSet<PKIAdventureStage>();

        private int verificationStep;

        public PKIAdventureGameState()
        {
            Reset("小熊探險家");
        }

        public PKIAdventureStage CurrentStage { get; private set; }
        public string PlayerNickname { get; private set; }
        public string SelectedAvatar { get; private set; }
        public bool KeyPairGenerated { get; private set; }
        public bool CsrSigned { get; private set; }
        public bool CsrSubmitted { get; private set; }
        public bool RaMismatchIdentified { get; private set; }
        public bool RaRejected { get; private set; }
        public bool RaApproved { get; private set; }
        public bool CertificateIssued { get; private set; }
        public bool CertificateRevoked { get; private set; }
        public string VerificationResult { get; private set; }
        public string CsrOrganization { get; private set; }
        public bool RevocationStatusChecked { get; private set; }
        public string RevocationMethod { get; private set; }
        public int VerificationStep { get { return verificationStep; } }

        public ICollection<PKIAdventureStage> CompletedStages
        {
            get { return new List<PKIAdventureStage>(completedStages); }
        }

        public void Reset(string nickname)
        {
            completedStages.Clear();
            CurrentStage = PKIAdventureStage.KeyGen;
            PlayerNickname = NormalizeNickname(nickname);
            SelectedAvatar = "Bear";
            KeyPairGenerated = false;
            CsrSigned = false;
            CsrSubmitted = false;
            RaMismatchIdentified = false;
            RaRejected = false;
            RaApproved = false;
            CertificateIssued = false;
            CertificateRevoked = false;
            VerificationResult = "尚未驗證";
            CsrOrganization = "森林學苑";
            RevocationStatusChecked = false;
            RevocationMethod = string.Empty;
            verificationStep = 0;
        }

        public void SetNickname(string nickname)
        {
            PlayerNickname = NormalizeNickname(nickname);
        }

        public void GenerateKeyPair()
        {
            EnsureStage(PKIAdventureStage.KeyGen);
            KeyPairGenerated = true;
        }

        public bool SelectShareableKey(bool selectedPublicKey)
        {
            EnsureStage(PKIAdventureStage.KeyGen);
            if (!KeyPairGenerated || !selectedPublicKey)
            {
                return false;
            }

            CompleteStage(PKIAdventureStage.KeyGen);
            return true;
        }

        public bool SignCsr(bool selectedPrivateKey)
        {
            EnsureStage(PKIAdventureStage.Csr);
            if (!KeyPairGenerated || !selectedPrivateKey)
            {
                return false;
            }

            CsrSigned = true;
            return true;
        }

        public bool SubmitCsr()
        {
            EnsureStage(PKIAdventureStage.Csr);
            if (!CsrSigned)
            {
                return false;
            }

            CsrSubmitted = true;
            CompleteStage(PKIAdventureStage.Csr);
            return true;
        }

        public bool IdentifyRaMismatch(string fieldName)
        {
            EnsureStage(PKIAdventureStage.Ra);
            if (!string.Equals(fieldName, "Organization", StringComparison.Ordinal))
            {
                return false;
            }

            RaMismatchIdentified = true;
            RaRejected = true;
            return true;
        }

        public bool CorrectOrganization(string organization)
        {
            EnsureStage(PKIAdventureStage.Ra);
            if (!RaRejected ||
                !string.Equals(
                    organization == null ? string.Empty : organization.Trim(),
                    "森林學院",
                    StringComparison.Ordinal))
            {
                return false;
            }

            CsrOrganization = "森林學院";
            return true;
        }

        public bool ResubmitRaReview()
        {
            EnsureStage(PKIAdventureStage.Ra);
            if (!RaMismatchIdentified ||
                !string.Equals(CsrOrganization, "森林學院", StringComparison.Ordinal))
            {
                return false;
            }

            RaApproved = true;
            CompleteStage(PKIAdventureStage.Ra);
            return true;
        }

        public bool IssueCertificate()
        {
            EnsureStage(PKIAdventureStage.Ca);
            if (!RaApproved)
            {
                return false;
            }

            CertificateIssued = true;
            CompleteStage(PKIAdventureStage.Ca);
            return true;
        }

        public bool RunVerificationCheck(int step)
        {
            EnsureStage(PKIAdventureStage.Verify);
            if (!CertificateIssued || CertificateRevoked || step != verificationStep + 1)
            {
                return false;
            }

            verificationStep = step;
            if (verificationStep == 4)
            {
                VerificationResult = "VALID";
                CompleteStage(PKIAdventureStage.Verify);
            }

            return true;
        }

        public bool RequestRevocation()
        {
            EnsureStage(PKIAdventureStage.Revoke);
            if (!CertificateIssued)
            {
                return false;
            }

            CertificateRevoked = true;
            VerificationResult = "REVOKED";
            return true;
        }

        public bool CheckRevocationStatus(string method)
        {
            EnsureStage(PKIAdventureStage.Revoke);
            if (!CertificateRevoked ||
                (!string.Equals(method, "CRL", StringComparison.Ordinal) &&
                 !string.Equals(method, "OCSP", StringComparison.Ordinal)))
            {
                return false;
            }

            RevocationMethod = method;
            RevocationStatusChecked = true;
            return true;
        }

        public bool VerifyAfterRevocation()
        {
            EnsureStage(PKIAdventureStage.Revoke);
            if (!CertificateRevoked || !RevocationStatusChecked)
            {
                return false;
            }

            VerificationResult = "INVALID — REVOKED";
            CompleteStage(PKIAdventureStage.Revoke);
            return true;
        }

        public bool MoveNext()
        {
            if (CurrentStage == PKIAdventureStage.Complete ||
                !completedStages.Contains(CurrentStage))
            {
                return false;
            }

            CurrentStage = (PKIAdventureStage)((int)CurrentStage + 1);
            return true;
        }

        private void CompleteStage(PKIAdventureStage stage)
        {
            completedStages.Add(stage);
        }

        private void EnsureStage(PKIAdventureStage stage)
        {
            if (CurrentStage != stage)
            {
                throw new InvalidOperationException(
                    "PKI Adventure stages must be completed in order.");
            }
        }

        private static string NormalizeNickname(string nickname)
        {
            string value = nickname == null ? string.Empty : nickname.Trim();
            return value.Length == 0 ? "小熊探險家" : value;
        }
    }
}
