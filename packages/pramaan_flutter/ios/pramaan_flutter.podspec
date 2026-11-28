Pod::Spec.new do |s|
  s.name             = 'pramaan_flutter'
  s.version          = '0.1.0'
  s.summary          = 'Secure Enclave device binding with App Attest for Pramaan.'
  s.homepage         = 'https://github.com/Breaktroughf1/pramaan'
  s.license          = { :type => 'MIT', :file => '../../../LICENSE' }
  s.author           = 'Breaktroughf1'
  s.source           = { :path => '.' }
  s.source_files     = 'Classes/**/*'
  s.dependency 'Flutter'
  s.platform         = :ios, '14.0'
  s.frameworks       = 'LocalAuthentication', 'DeviceCheck', 'CryptoKit', 'Security'
  s.swift_version    = '5.0'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
end
