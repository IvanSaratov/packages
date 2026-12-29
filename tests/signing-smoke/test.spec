Name: packages-signing-test
Version: 0.0.1
Release: 1.fc44
Summary: Inert fixture for the repository signing check
License: MIT
BuildArch: noarch
AutoReqProv: no

# No code is compiled. Keep architecture-specific flags out of the RPM header.
%global optflags -O2

%description
One test file. This package is never installed or published.

%install
mkdir -p %{buildroot}/usr/share/%{name}
printf 'RPM signing test\n' > %{buildroot}/usr/share/%{name}/fixture

%files
%attr(0644,root,root) /usr/share/%{name}/fixture
