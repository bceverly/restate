package OpenSSL::safe::installdata;

use strict;
use warnings;
use Exporter;
our @ISA = qw(Exporter);
our @EXPORT = qw(
    @PREFIX
    @libdir
    @BINDIR @BINDIR_REL_PREFIX
    @LIBDIR @LIBDIR_REL_PREFIX
    @INCLUDEDIR @INCLUDEDIR_REL_PREFIX
    @APPLINKDIR @APPLINKDIR_REL_PREFIX
    @ENGINESDIR @ENGINESDIR_REL_LIBDIR
    @MODULESDIR @MODULESDIR_REL_LIBDIR
    @PKGCONFIGDIR @PKGCONFIGDIR_REL_LIBDIR
    @CMAKECONFIGDIR @CMAKECONFIGDIR_REL_LIBDIR
    $COMMENT $VERSION @LDLIBS
);

our $COMMENT                    = 'This file should be used when building against this OpenSSL build, and should never be installed';
our @PREFIX                     = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351' );
our @libdir                     = ( '' );
our @BINDIR                     = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351/apps' );
our @BINDIR_REL_PREFIX          = ( 'apps' );
our @LIBDIR                     = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351' );
our @LIBDIR_REL_PREFIX          = ( '' );
our @INCLUDEDIR                 = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351/include', '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351/../../third_party/openssl-3.5.10/include' );
our @INCLUDEDIR_REL_PREFIX      = ( 'include', '../../third_party/openssl-3.5.10/include' );
our @APPLINKDIR                 = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351/ms' );
our @APPLINKDIR_REL_PREFIX      = ( 'ms' );
our @ENGINESDIR                 = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351/engines' );
our @ENGINESDIR_REL_LIBDIR      = ( 'engines' );
our @MODULESDIR                 = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351/providers' );
our @MODULESDIR_REL_LIBDIR      = ( 'providers' );
our @PKGCONFIGDIR               = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351' );
our @PKGCONFIGDIR_REL_LIBDIR    = ( '.' );
our @CMAKECONFIGDIR             = ( '/home/bceverly/dev/restate/.openssl/windows-aarch64-3.5.10.3703351' );
our @CMAKECONFIGDIR_REL_LIBDIR  = ( '.' );
our $VERSION                    = '3.5.10';
our @LDLIBS                     =
    # Unix and Windows use space separation, VMS uses comma separation
    $^O eq 'VMS'
    ? split(/ *, */, '-lws2_32 -lgdi32 -lcrypt32 ')
    : split(/ +/, '-lws2_32 -lgdi32 -lcrypt32 ');

1;
