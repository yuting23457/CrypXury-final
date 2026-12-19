using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace CrypTool.Plugins.PKIIdentityVisualizer
{
    public partial class PKIIdentityVisualizerPresentation :
        UserControl
    {
        private readonly PKIIdentityVisualizer plugin;
        private readonly Random random = new Random();
        private Dictionary<string, string> currentSubjectFields;
        private bool currentDocumentMatches;
        private bool updatingIdentityType;

        public PKIIdentityVisualizerPresentation(
            PKIIdentityVisualizer plugin)
        {
            InitializeComponent();

            this.plugin = plugin;

            ResetChecklist();
            SetIdentityImage(
                PKIIdentityVisualizerSettings.IdentityType.StudentID);
            updatingIdentityType = true;
            IdentityTypeCombo.SelectedIndex = 0;
            updatingIdentityType = false;
        }

        public void LoadCsr(
            Dictionary<string, string> subjectFields,
            PKIIdentityVisualizerSettings.IdentityType identityType,
            string logText,
            bool generateTrainingCase,
            bool forceMatchingCase)
        {
            Dispatcher.Invoke(() =>
            {
                SetIdentityImage(identityType);
                currentSubjectFields = subjectFields;
                SetApplicantText(subjectFields, identityType);
                SetIdentityEvidenceText(
                    subjectFields,
                    identityType,
                    generateTrainingCase,
                    forceMatchingCase);
                ResultText.Text = "UNVERIFIED";
                ResultText.Foreground = BrushFromHex("#64748B");
                VerificationLogText.Text = logText;
                SetActionButtons(true);
            });
        }

        public bool CurrentDocumentMatches
        {
            get => currentDocumentMatches;
        }

        public void UpdateIdentityDocumentType(
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            Dispatcher.Invoke(() =>
            {
                updatingIdentityType = true;
                IdentityTypeCombo.SelectedIndex = (int)identityType;
                updatingIdentityType = false;

                SetIdentityImage(identityType);
                if (currentSubjectFields != null)
                {
                    SetIdentityEvidenceText(
                        currentSubjectFields,
                        identityType,
                        false,
                        false);
                }
                StudentIdText.Text =
                    GetIdentityLabel(identityType) + ": " +
                    GetCurrentIdentityValue();
            });
        }

        public void ShowUnverified(
            PKIIdentityVisualizerSettings.IdentityType identityType,
            string logText)
        {
            Dispatcher.Invoke(() =>
            {
                SetIdentityImage(identityType);
                NameText.Text = "Name: -";
                StudentIdText.Text = GetIdentityLabel(identityType) + ": -";
                EmailText.Text = "Email: -";
                OrganizationText.Text = "Organization: -";
                DepartmentText.Text = "Department: -";
                CountryText.Text = "Country: -";
                DocumentNameText.Text = "Document Name: -";
                DocumentIdText.Text = GetIdentityLabel(identityType) + ": -";
                DocumentEmailText.Text = "Document Email: -";
                DocumentOrganizationText.Text = "Document Organization: -";
                EvidenceHintText.Text = "No identity document loaded.";
                EvidenceHintText.Foreground = BrushFromHex("#64748B");
                ResetChecklist();
                ResultText.Text = "UNVERIFIED";
                ResultText.Foreground = BrushFromHex("#64748B");
                VerificationLogText.Text = logText;
                SetActionButtons(true);
            });
        }

        public void BeginVerification(
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            Dispatcher.Invoke(() =>
            {
                VerifyButton.IsEnabled = false;
                ApproveButton.IsEnabled = true;
                RejectButton.IsEnabled = true;
                SetIdentityImage(identityType);
                ResetChecklist();
                ResultText.Text = "VERIFYING...";
                ResultText.Foreground = BrushFromHex("#2563EB");
                VerificationLogText.Text = "Loading CSR...";
            });
        }

        public void ResetVerificationDisplay(
            PKIIdentityVisualizerSettings.IdentityType identityType,
            string logText)
        {
            Dispatcher.Invoke(() =>
            {
                VerifyButton.IsEnabled = false;
                ApproveButton.IsEnabled = true;
                RejectButton.IsEnabled = true;
                SetIdentityImage(identityType);
                ResetChecklist();
                ResultText.Text = "VERIFYING...";
                ResultText.Foreground = BrushFromHex("#2563EB");
                VerificationLogText.Text = logText;
            });
        }

        public void SetChecklistState(
            string item,
            bool valid)
        {
            Dispatcher.Invoke(() =>
            {
                TextBlock target = null;

                switch (item)
                {
                    case "Subject":
                        target = SubjectCheckText;
                        break;

                    case "PublicKey":
                        target = PublicKeyCheckText;
                        break;

                    case "Signature":
                        target = SignatureCheckText;
                        break;

                    case "Email":
                        target = EmailCheckText;
                        break;

                    case "Organization":
                        target = OrganizationCheckText;
                        break;

                    case "Department":
                        target = DepartmentCheckText;
                        break;
                }

                if (target == null)
                {
                    return;
                }

                target.Text = (valid ? "[OK] " : "[FAIL] ") +
                              target.Tag;
                target.Foreground = valid
                    ? BrushFromHex("#15803D")
                    : BrushFromHex("#B91C1C");
            });
        }

        public void UpdateVerificationLog(string logText)
        {
            Dispatcher.Invoke(() =>
            {
                VerificationLogText.Text = logText;
            });
        }

        public void FinishVerification(
            string result,
            string logText)
        {
            Dispatcher.Invoke(() =>
            {
                VerifyButton.IsEnabled = true;
                ApproveButton.IsEnabled = true;
                RejectButton.IsEnabled = true;
                ResultText.Text = result;
                ResultText.Foreground = result == "VALID"
                    ? BrushFromHex("#15803D")
                    : result == "INVALID"
                        ? BrushFromHex("#B91C1C")
                        : BrushFromHex("#64748B");
                VerificationLogText.Text = logText;
            });
        }

        private void Verify_Click(
            object sender,
            RoutedEventArgs e)
        {
            plugin.StartNewAutomaticVerification();
            e.Handled = true;
        }

        private void Approve_Click(
            object sender,
            RoutedEventArgs e)
        {
            plugin.ApproveIdentityFromPresentation();
            e.Handled = true;
        }

        private void Reject_Click(
            object sender,
            RoutedEventArgs e)
        {
            plugin.RejectIdentityFromPresentation();
            e.Handled = true;
        }

        private void IdentityTypeCombo_SelectionChanged(
            object sender,
            SelectionChangedEventArgs e)
        {
            if (updatingIdentityType ||
                IdentityTypeCombo.SelectedIndex < 0)
            {
                return;
            }

            plugin.ChangeIdentityDocumentTypeFromPresentation(
                (PKIIdentityVisualizerSettings.IdentityType)
                IdentityTypeCombo.SelectedIndex);
        }

        private void SetActionButtons(bool enabled)
        {
            VerifyButton.IsEnabled = enabled;
            ApproveButton.IsEnabled = enabled;
            RejectButton.IsEnabled = enabled;
        }

        private void SetApplicantText(
            Dictionary<string, string> subjectFields,
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            NameText.Text =
                "Name: " + GetSubjectValue(subjectFields, "CN");
            StudentIdText.Text =
                GetIdentityLabel(identityType) + ": " +
                BuildTeachingIdentityNumber(subjectFields, identityType);
            EmailText.Text =
                "Email: " + GetSubjectValue(subjectFields, "E");
            OrganizationText.Text =
                "Organization: " + GetSubjectValue(subjectFields, "O");
            DepartmentText.Text =
                "Department: " + GetSubjectValue(subjectFields, "OU");
            CountryText.Text =
                "Country: " + GetSubjectValue(subjectFields, "C");
        }

        private void SetIdentityEvidenceText(
            Dictionary<string, string> subjectFields,
            PKIIdentityVisualizerSettings.IdentityType identityType,
            bool generateNewScenario,
            bool forceMatchingCase)
        {
            if (subjectFields == null)
            {
                return;
            }

            if (forceMatchingCase)
            {
                currentDocumentMatches = true;
            }
            else if (generateNewScenario)
            {
                currentDocumentMatches = random.Next(100) >= 45;
            }

            string documentName = GetSubjectValue(subjectFields, "CN");
            string documentEmail = GetSubjectValue(subjectFields, "E");
            string documentOrganization = GetSubjectValue(subjectFields, "O");
            string documentId =
                BuildTeachingIdentityNumber(subjectFields, identityType);

            if (!currentDocumentMatches)
            {
                switch (random.Next(4))
                {
                    case 0:
                        documentName = "Eve Chen";
                        break;

                    case 1:
                        documentEmail = "eve@example.com";
                        break;

                    case 2:
                        documentOrganization = "Unknown Authority";
                        break;

                    default:
                        documentId = BuildWrongIdentityNumber(identityType);
                        break;
                }
            }

            DocumentNameText.Text = "Document Name: " + documentName;
            DocumentIdText.Text =
                GetIdentityLabel(identityType) + ": " + documentId;
            DocumentEmailText.Text = "Document Email: " + documentEmail;
            DocumentOrganizationText.Text =
                "Document Organization: " + documentOrganization;

            EvidenceHintText.Text =
                "Compare these document fields with the CSR applicant before choosing.";
            EvidenceHintText.Foreground = BrushFromHex("#64748B");
        }

        private string BuildWrongIdentityNumber(
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            switch (identityType)
            {
                case PKIIdentityVisualizerSettings.IdentityType.NationalID:
                    return "NID-MISMATCH";

                case PKIIdentityVisualizerSettings.IdentityType.Passport:
                    return "P-MISMATCH";

                default:
                    return "MISMATCH";
            }
        }

        private string BuildTeachingIdentityNumber(
            Dictionary<string, string> subjectFields,
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            string email = GetSubjectValue(subjectFields, "E");

            if (email == "-")
            {
                return "-";
            }

            int atIndex = email.IndexOf('@');
            string localPart = atIndex > 0
                ? email.Substring(0, atIndex).ToUpperInvariant()
                : email.ToUpperInvariant();

            switch (identityType)
            {
                case PKIIdentityVisualizerSettings.IdentityType.NationalID:
                    return "NID-" + localPart;

                case PKIIdentityVisualizerSettings.IdentityType.Passport:
                    return "P-" + localPart;

                default:
                    return localPart;
            }
        }

        private string GetIdentityLabel(
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            switch (identityType)
            {
                case PKIIdentityVisualizerSettings.IdentityType.NationalID:
                    return "National ID";

                case PKIIdentityVisualizerSettings.IdentityType.Passport:
                    return "Passport No.";

                default:
                    return "Student ID";
            }
        }

        private string GetCurrentIdentityValue()
        {
            string text = StudentIdText.Text;
            int separatorIndex = text.IndexOf(':');

            return separatorIndex >= 0 &&
                   separatorIndex + 1 < text.Length
                ? text.Substring(separatorIndex + 1).Trim()
                : "-";
        }

        private string GetSubjectValue(
            Dictionary<string, string> subjectFields,
            string key)
        {
            string value;

            return subjectFields != null &&
                   subjectFields.TryGetValue(key, out value) &&
                   !string.IsNullOrWhiteSpace(value)
                ? value
                : "-";
        }

        private void ResetChecklist()
        {
            SetPendingCheck(SubjectCheckText);
            SetPendingCheck(PublicKeyCheckText);
            SetPendingCheck(SignatureCheckText);
            SetPendingCheck(EmailCheckText);
            SetPendingCheck(OrganizationCheckText);
            SetPendingCheck(DepartmentCheckText);
        }

        private void SetPendingCheck(TextBlock textBlock)
        {
            textBlock.Text = "[...] " + textBlock.Tag;
            textBlock.Foreground = BrushFromHex("#64748B");
        }

        private void SetIdentityImage(
            PKIIdentityVisualizerSettings.IdentityType identityType)
        {
            string imageName = "student_card.png";
            string title = "Student ID";

            switch (identityType)
            {
                case PKIIdentityVisualizerSettings.IdentityType.NationalID:
                    imageName = "national_id.png";
                    title = "National ID";
                    break;

                case PKIIdentityVisualizerSettings.IdentityType.Passport:
                    imageName = "passport.png";
                    title = "Passport";
                    break;
            }

            IdentityTypeText.Text = title;
            IdentityImage.Source =
                new BitmapImage(
                    new Uri(
                        "pack://application:,,,/PKIIdentityVisualizer;component/images/" +
                        imageName));
        }

        private Brush BrushFromHex(string color)
        {
            return new SolidColorBrush(
                (Color)ColorConverter.ConvertFromString(color));
        }
    }
}
