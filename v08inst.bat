$env:GHIDRA_INSTALL_DIR = "C:\Tools\ghidra_12.0.4_PUBLIC"

  # Create the correct plugin.properties
  $pluginPropsPath =
  "$env:GHIDRA_INSTALL_DIR\Ghidra\Extensions\AttestationRegimeClassifier\plugin.properties"

  $pluginProps = @"
  name=Attestation Regime Classifier
  author=Daniyel Yaacov Bilar / Chokmah LLC
  version=0.8.0
  description=Computability-bounded firmware triage. Classifies functions into three attestation
  regimes (Regime 1/2/3) per Bilar 2026.
  class=chokmah.plugin.attestation.RegimeAnalyzerPlugin
  "@

  $pluginProps | Out-File -FilePath $pluginPropsPath -Encoding UTF8 -NoNewline

  # Verify
  cat $pluginPropsPath