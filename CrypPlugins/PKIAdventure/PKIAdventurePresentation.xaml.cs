using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;

namespace CrypTool.Plugins.PKIAdventure
{
    public partial class PKIAdventurePresentation : UserControl
    {
        private readonly PKIAdventureGameState state;
        private readonly PKIAdventureSettings settings;
        private bool updatingNickname;

        public PKIAdventurePresentation(
            PKIAdventureGameState state,
            PKIAdventureSettings settings)
        {
            this.state = state;
            this.settings = settings;
            InitializeComponent();
            settings.PropertyChanged += Settings_PropertyChanged;
            ResetPresentation();
        }

        public void Dispose()
        {
            settings.PropertyChanged -= Settings_PropertyChanged;
        }

        private void Settings_PropertyChanged(object sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == "EnableAnimations" && !settings.EnableAnimations)
            {
                BeginAnimation(OpacityProperty, null);
            }
        }

        private void NicknameBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (updatingNickname || state == null || CsrNameText == null)
            {
                return;
            }

            state.SetNickname(NicknameBox.Text);
            RefreshNicknameDisplays();
        }

        private void GenerateKeysButton_Click(object sender, RoutedEventArgs e)
        {
            state.GenerateKeyPair();
            KeyCards.Visibility = Visibility.Visible;
            PlayPop(KeyCards);
            SetFeedback(
                "USER 引導員",
                "金鑰已產生！請判斷哪一把可以公開分享。",
                "公鑰用於驗證或加密，可以公開；私鑰用於簽章或解密，必須保密。");
        }

        private void SharePublicButton_Click(object sender, RoutedEventArgs e)
        {
            if (state.SelectShareableKey(true))
            {
                SetStageComplete("答對了！公鑰可以分享，私鑰要留在自己手中。");
            }
        }

        private void SharePrivateButton_Click(object sender, RoutedEventArgs e)
        {
            state.SelectShareableKey(false);
            SetFeedback(
                "USER 引導員",
                "再想想看：私鑰若被別人拿走，對方可能冒用你的身分。",
                "私鑰不可公開，也不應放進 CSR 或憑證中。");
        }

        private void SignWithPublicButton_Click(object sender, RoutedEventArgs e)
        {
            state.SignCsr(false);
            SetFeedback(
                "USER 引導員",
                "公鑰可以驗證簽章，但不能代表申請者建立簽章。請再試一次。",
                "CSR 內含申請資料與公鑰；申請者以自己的私鑰簽署 CSR。");
        }

        private void SignWithPrivateButton_Click(object sender, RoutedEventArgs e)
        {
            if (state.SignCsr(true))
            {
                SubmitCsrButton.IsEnabled = true;
                SetFeedback(
                    "USER 引導員",
                    "CSR 已用申請者私鑰簽署。私鑰本身不會被放進信封。",
                    "RA 與 CA 可以使用 CSR 中的公鑰檢查申請者簽章。");
            }
        }

        private void SubmitCsrButton_Click(object sender, RoutedEventArgs e)
        {
            if (!state.SubmitCsr())
            {
                return;
            }

            EnvelopeVisual.Visibility = Visibility.Visible;
            PlayEnvelopeAnimation();
            SetStageComplete("CSR 信封已安全送往 RA 身分審核站。");
        }

        private void OrganizationMismatchButton_Click(object sender, RoutedEventArgs e)
        {
            if (!state.IdentifyRaMismatch("Organization"))
            {
                return;
            }

            RaDecisionText.Text = "REJECTED — 組織名稱不一致";
            RaDecisionText.Foreground = BrushFromHex("#C74E59");
            OrganizationCorrectionBox.IsEnabled = true;
            OrganizationCorrectionBox.Text = "森林學院";
            ResubmitRaButton.IsEnabled = true;
            SetFeedback(
                "RA 審核員",
                "找到了！CSR 寫的是森林學苑，身分證明是森林學院。請修正後重新送審。",
                "這是簡化的審核。真實 RA 還會核對身分文件、組織授權與其他證據。");
        }

        private void ResubmitRaButton_Click(object sender, RoutedEventArgs e)
        {
            if (!state.CorrectOrganization(OrganizationCorrectionBox.Text))
            {
                SetFeedback(
                    "RA 審核員",
                    "修正內容仍需與身分證明完全相同：森林學院。",
                    "資料一致性是 RA 審核的重要部分。");
                return;
            }

            if (state.ResubmitRaReview())
            {
                RaDecisionText.Text = "APPROVED";
                RaDecisionText.Foreground = BrushFromHex("#477A57");
                OrganizationCorrectionBox.IsEnabled = false;
                ResubmitRaButton.IsEnabled = false;
                SetStageComplete("資料一致，RA 已核准申請。");
            }
        }

        private void IssueCertificateButton_Click(object sender, RoutedEventArgs e)
        {
            if (!state.IssueCertificate())
            {
                SetFeedback("CA 教授", "必須先取得 RA 核准。", "CA 只會處理通過身分審核的申請。");
                return;
            }

            CertificateVisual.Visibility = Visibility.Visible;
            RefreshNicknameDisplays();
            PlayPop(CertificateVisual);
            SetStageComplete("模擬憑證已核發，並加上 CA 簽章標記。");
        }

        private void VerifyStep1Button_Click(object sender, RoutedEventArgs e)
        {
            CompleteVerificationStep(1, VerifyStep1Button, VerifyStep2Button,
                "CA 簽章與信任鏈通過。下一步檢查有效期間。");
        }

        private void VerifyStep2Button_Click(object sender, RoutedEventArgs e)
        {
            CompleteVerificationStep(2, VerifyStep2Button, VerifyStep3Button,
                "目前時間落在憑證有效期間內。");
        }

        private void VerifyStep3Button_Click(object sender, RoutedEventArgs e)
        {
            CompleteVerificationStep(3, VerifyStep3Button, VerifyStep4Button,
                "憑證主體與預期用途符合本次情境。");
        }

        private void VerifyStep4Button_Click(object sender, RoutedEventArgs e)
        {
            if (!state.RunVerificationCheck(4))
            {
                return;
            }

            MarkCheckPassed(VerifyStep4Button);
            VerificationResultText.Text = "VALID";
            VerificationResultText.Foreground = BrushFromHex("#477A57");
            SetStageComplete("四項檢查全部通過，這張模擬憑證目前有效。");
        }

        private void RequestRevokeButton_Click(object sender, RoutedEventArgs e)
        {
            if (!state.RequestRevocation())
            {
                return;
            }

            RequestRevokeButton.IsEnabled = false;
            CrlButton.IsEnabled = true;
            OcspButton.IsEnabled = true;
            RevocationResultText.Text = "憑證狀態：REVOKED";
            RevocationResultText.Foreground = BrushFromHex("#C74E59");
            SetFeedback(
                "CA 教授",
                "憑證已標記為 REVOKED。請用 CRL 或 OCSP 查詢撤銷狀態。",
                "撤銷不會讓已洩漏的私鑰消失，而是通知驗證者不再信任該憑證。");
        }

        private void CrlButton_Click(object sender, RoutedEventArgs e)
        {
            CompleteRevocationLookup("CRL");
        }

        private void OcspButton_Click(object sender, RoutedEventArgs e)
        {
            CompleteRevocationLookup("OCSP");
        }

        private void VerifyRevokedButton_Click(object sender, RoutedEventArgs e)
        {
            if (!state.VerifyAfterRevocation())
            {
                return;
            }

            RevocationResultText.Text = "INVALID — REVOKED";
            RevocationResultText.Foreground = BrushFromHex("#C74E59");
            SetStageComplete("再次驗證失敗：憑證已撤銷。你完成了六個 PKI 任務！");
        }

        private void NextButton_Click(object sender, RoutedEventArgs e)
        {
            if (state.MoveNext())
            {
                UpdateCurrentStage();
            }
        }

        private void HintButton_Click(object sender, RoutedEventArgs e)
        {
            SetFeedback(CurrentNpcName(), HintForStage(state.CurrentStage), PrincipleForStage(state.CurrentStage));
        }

        private void RestartButton_Click(object sender, RoutedEventArgs e)
        {
            state.Reset("小熊探險家");
            ResetPresentation();
        }

        private void CompleteVerificationStep(
            int step,
            Button currentButton,
            Button nextButton,
            string message)
        {
            if (!state.RunVerificationCheck(step))
            {
                return;
            }

            MarkCheckPassed(currentButton);
            nextButton.IsEnabled = true;
            SetFeedback("USER 引導員", message, PrincipleForStage(PKIAdventureStage.Verify));
        }

        private void CompleteRevocationLookup(string method)
        {
            if (!state.CheckRevocationStatus(method))
            {
                return;
            }

            VerifyRevokedButton.IsEnabled = true;
            SetFeedback(
                "CA 教授",
                method + " 查詢結果：REVOKED。現在請再次驗證憑證。",
                method == "CRL"
                    ? "CRL 是 CA 定期發布的憑證撤銷清單。"
                    : "OCSP 可向狀態服務查詢特定憑證是否已撤銷。");
        }

        private void SetStageComplete(string message)
        {
            NextButton.IsEnabled = true;
            SetFeedback(CurrentNpcName(), message, PrincipleForStage(state.CurrentStage));
            UpdateRoute();
        }

        private void SetFeedback(string npcName, string message, string principle)
        {
            NpcNameText.Text = npcName;
            DialogueText.Text = message;
            PrincipleText.Text = principle;
        }

        private void ResetPresentation()
        {
            updatingNickname = true;
            NicknameBox.Text = state.PlayerNickname;
            updatingNickname = false;

            KeyCards.Visibility = Visibility.Collapsed;
            EnvelopeVisual.Visibility = Visibility.Collapsed;
            SubmitCsrButton.IsEnabled = false;
            OrganizationCorrectionBox.Text = string.Empty;
            OrganizationCorrectionBox.IsEnabled = false;
            ResubmitRaButton.IsEnabled = false;
            RaDecisionText.Text = "等待審核";
            RaDecisionText.Foreground = BrushFromHex("#8A6B59");
            CertificateVisual.Visibility = Visibility.Collapsed;
            ResetVerificationButtons();
            RequestRevokeButton.IsEnabled = true;
            CrlButton.IsEnabled = false;
            OcspButton.IsEnabled = false;
            VerifyRevokedButton.IsEnabled = false;
            RevocationResultText.Text = "憑證狀態：VALID";
            RevocationResultText.Foreground = BrushFromHex("#477A57");
            PrincipleExpander.IsExpanded = false;
            RefreshNicknameDisplays();
            UpdateCurrentStage();
        }

        private void ResetVerificationButtons()
        {
            VerifyStep1Button.IsEnabled = true;
            VerifyStep2Button.IsEnabled = false;
            VerifyStep3Button.IsEnabled = false;
            VerifyStep4Button.IsEnabled = false;
            ResetCheckButton(VerifyStep1Button, "1. CA 簽章與信任鏈");
            ResetCheckButton(VerifyStep2Button, "2. 憑證有效期間");
            ResetCheckButton(VerifyStep3Button, "3. 憑證主體與預期用途");
            ResetCheckButton(VerifyStep4Button, "4. 撤銷狀態");
            VerificationResultText.Text = "等待檢查";
            VerificationResultText.Foreground = BrushFromHex("#8A6B59");
        }

        private void UpdateCurrentStage()
        {
            KeyGenPanel.Visibility = Visibility.Collapsed;
            CsrPanel.Visibility = Visibility.Collapsed;
            RaPanel.Visibility = Visibility.Collapsed;
            CaPanel.Visibility = Visibility.Collapsed;
            VerifyPanel.Visibility = Visibility.Collapsed;
            RevokePanel.Visibility = Visibility.Collapsed;
            CompletionPanel.Visibility = Visibility.Collapsed;
            NextButton.IsEnabled = false;
            NextButton.Visibility = Visibility.Visible;

            switch (state.CurrentStage)
            {
                case PKIAdventureStage.KeyGen:
                    KeyGenPanel.Visibility = Visibility.Visible;
                    CurrentStageText.Text = "  •  第 1 關：KeyGen";
                    SetNpc("user.png", "USER 引導員");
                    SetFeedback("USER 引導員", "歡迎來到 PKI 森林！先從公鑰與私鑰開始吧。", PrincipleForStage(state.CurrentStage));
                    break;
                case PKIAdventureStage.Csr:
                    CsrPanel.Visibility = Visibility.Visible;
                    CurrentStageText.Text = "  •  第 2 關：CSR";
                    SetNpc("user.png", "USER 引導員");
                    SetFeedback("USER 引導員", "填妥申請資料後，請選擇正確的金鑰簽署 CSR。", PrincipleForStage(state.CurrentStage));
                    break;
                case PKIAdventureStage.Ra:
                    RaPanel.Visibility = Visibility.Visible;
                    CurrentStageText.Text = "  •  第 3 關：RA";
                    SetNpc("ra.png", "RA 審核員");
                    SetFeedback("RA 審核員", "請比較 CSR 與身分證明，找出不一致的欄位。", PrincipleForStage(state.CurrentStage));
                    break;
                case PKIAdventureStage.Ca:
                    CaPanel.Visibility = Visibility.Visible;
                    CurrentStageText.Text = "  •  第 4 關：CA";
                    SetNpc("ca.png", "CA 教授");
                    SetFeedback("CA 教授", "RA 已核准。現在由 CA 核發並簽署模擬憑證。", PrincipleForStage(state.CurrentStage));
                    break;
                case PKIAdventureStage.Verify:
                    VerifyPanel.Visibility = Visibility.Visible;
                    CurrentStageText.Text = "  •  第 5 關：Verify";
                    SetNpc("user.png", "USER 引導員");
                    SetFeedback("USER 引導員", "驗證不能只看一項資訊，請依序完成四項檢查。", PrincipleForStage(state.CurrentStage));
                    break;
                case PKIAdventureStage.Revoke:
                    RevokePanel.Visibility = Visibility.Visible;
                    CurrentStageText.Text = "  •  第 6 關：Revoke";
                    SetNpc("ca.png", "CA 教授");
                    SetFeedback("CA 教授", "私鑰疑似洩漏時，應立即申請撤銷憑證。", PrincipleForStage(state.CurrentStage));
                    break;
                case PKIAdventureStage.Complete:
                    CompletionPanel.Visibility = Visibility.Visible;
                    CurrentStageText.Text = "  •  冒險完成";
                    SetNpc("bear.png", state.PlayerNickname);
                    SetFeedback(state.PlayerNickname, "恭喜！你已完成 PKI 森林六個任務。", "這張完成卡片是教學紀念，不是真實憑證。");
                    NextButton.Visibility = Visibility.Collapsed;
                    RefreshNicknameDisplays();
                    PlayPop(CompletionPanel);
                    break;
            }

            UpdateRoute();
            RefreshNicknameDisplays();
        }

        private void UpdateRoute()
        {
            Border[] routes =
            {
                RouteKeyGen,
                RouteCsr,
                RouteRa,
                RouteCa,
                RouteVerify,
                RouteRevoke
            };

            for (int index = 0; index < routes.Length; index++)
            {
                PKIAdventureStage stage = (PKIAdventureStage)index;
                if (state.CompletedStages.Contains(stage))
                {
                    routes[index].Background = BrushFromHex("#DDF1E6");
                }
                else if (state.CurrentStage == stage)
                {
                    routes[index].Background = BrushFromHex("#FFF0CC");
                }
                else
                {
                    routes[index].Background = BrushFromHex("#F3E7DA");
                }
            }
        }

        private void RefreshNicknameDisplays()
        {
            CsrNameText.Text = "申請者：" + state.PlayerNickname;
            CertificateNameText.Text = "主體：" + state.PlayerNickname;
            CompletionNameText.Text = "冒險者：" + state.PlayerNickname;
        }

        private void SetNpc(string fileName, string name)
        {
            NpcImage.Source = new BitmapImage(
                new Uri(
                    "/PKIAdventure;component/Images/" + fileName,
                    UriKind.Relative));
            NpcNameText.Text = name;
        }

        private string CurrentNpcName()
        {
            switch (state.CurrentStage)
            {
                case PKIAdventureStage.Ra:
                    return "RA 審核員";
                case PKIAdventureStage.Ca:
                case PKIAdventureStage.Revoke:
                    return "CA 教授";
                case PKIAdventureStage.Complete:
                    return state.PlayerNickname;
                default:
                    return "USER 引導員";
            }
        }

        private static string HintForStage(PKIAdventureStage stage)
        {
            switch (stage)
            {
                case PKIAdventureStage.KeyGen:
                    return "提示：想想看，哪一把鑰匙可以讓任何人用來驗證你？";
                case PKIAdventureStage.Csr:
                    return "提示：只有申請者持有的秘密，才能證明 CSR 真的是他送出的。";
                case PKIAdventureStage.Ra:
                    return "提示：比較兩份文件中的組織名稱。";
                case PKIAdventureStage.Ca:
                    return "提示：RA 核准後，CA 才能核發憑證。";
                case PKIAdventureStage.Verify:
                    return "提示：請由上到下依序完成四項驗證。";
                case PKIAdventureStage.Revoke:
                    return "提示：撤銷後使用 CRL 或 OCSP 查詢，再重新驗證。";
                default:
                    return "你已完成所有任務，可以重新開始。";
            }
        }

        private static string PrincipleForStage(PKIAdventureStage stage)
        {
            switch (stage)
            {
                case PKIAdventureStage.KeyGen:
                    return "公鑰可以分享；私鑰必須由持有人安全保存。此處只產生教學代碼，不是真實金鑰。";
                case PKIAdventureStage.Csr:
                    return "CSR 包含申請資訊與公鑰，申請者以私鑰簽署；私鑰不會隨 CSR 傳送。";
                case PKIAdventureStage.Ra:
                    return "RA 負責查核申請資料與身分證據；真實流程通常比本遊戲更完整。";
                case PKIAdventureStage.Ca:
                    return "CA 使用自己的私鑰簽署憑證，使驗證者能確認簽發來源與完整性。";
                case PKIAdventureStage.Verify:
                    return "憑證驗證包含信任鏈、有效期間、主體與用途，以及撤銷狀態。";
                case PKIAdventureStage.Revoke:
                    return "CRL 與 OCSP 可提供撤銷狀態；發布、更新及快取可能造成時間差。";
                default:
                    return "PKI 教學模擬完成。";
            }
        }

        private void PlayPop(FrameworkElement element)
        {
            if (!settings.EnableAnimations)
            {
                return;
            }

            element.Opacity = 0.35;
            DoubleAnimation animation = new DoubleAnimation(0.35, 1.0, TimeSpan.FromMilliseconds(320));
            Storyboard storyboard = new Storyboard();
            storyboard.Children.Add(animation);
            Storyboard.SetTarget(animation, element);
            Storyboard.SetTargetProperty(animation, new PropertyPath(OpacityProperty));
            storyboard.Begin();
        }

        private void PlayEnvelopeAnimation()
        {
            if (!settings.EnableAnimations)
            {
                return;
            }

            TranslateTransform transform = new TranslateTransform();
            EnvelopeVisual.RenderTransform = transform;
            DoubleAnimation animation = new DoubleAnimation(0, 80, TimeSpan.FromMilliseconds(520));
            animation.AutoReverse = true;
            Storyboard storyboard = new Storyboard();
            storyboard.Children.Add(animation);
            Storyboard.SetTarget(animation, EnvelopeVisual);
            Storyboard.SetTargetProperty(
                animation,
                new PropertyPath("(UIElement.RenderTransform).(TranslateTransform.X)"));
            storyboard.Begin();
        }

        private static void MarkCheckPassed(Button button)
        {
            button.Content = "✓ " + button.Content;
            button.Background = BrushFromHex("#DDF1E6");
            button.IsEnabled = false;
        }

        private static void ResetCheckButton(Button button, string content)
        {
            button.Content = content;
            button.ClearValue(BackgroundProperty);
        }

        private static Brush BrushFromHex(string value)
        {
            return (Brush)new BrushConverter().ConvertFromString(value);
        }
    }
}
