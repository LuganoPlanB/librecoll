#!/bin/sh
# Copyright (C) 2026 J.F.Dockes
#
# License: GPL 2.1
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2.1 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program; if not, write to the
# Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

# Creating a Python virtual environment with everything to support recoll. This may be too
# much for your needs, adjust the package list to taste.
#
# Note: if you install the full list, a number of system packages will be needed for
# building or supporting the Python packages. On a Debian system, the full list would be:
#
# For creating and populating the venv:
#   apt install recollcmd python3.13-venv g++ pkgconf  python3-dev  \
#     libmecab-dev libgirepository-2.0-dev gir1.2-poppler-0.18 libcairo2-dev
#
# For supporting rar archives. You need to activate the non-free part of the Debian repository first
#   apt install libunrar5t64
#
# The build environment is needed for python-mecab-ko and poppler annotations (pygobject),
# so if you don't need these, you can remove the python packages from the list and
# dispense with pkgconf, g++ and python3-dev
#
# If you are not running a debian-based distribution, you will need to adjust the package
# names in the above list

fatal()
{
    echo $*; exit 1
}
usage()
{
    fatal "Usage: `basename $0` <targetdir>"
}

test $# = 1 || usage

tdir=$1

# Look in the Python path for the recoll and recollchm extensions. They are not in pypi,
# and not easy to rebuild, so we will copy them from the system to the target venv. I
# guess that we could set up the venv to use system packages instead.
ppath=`echo 'import sys;print(sys.path)' | python3 | sed -e "s/', '/ /g" -e "s/\[' //" -e "s/']//"`
rclfound=no
for recolldir in $ppath;do
    if test -d $recolldir/recoll; then
        rclfound=yes
        break;
    fi
done
if test $rclfound != yes;then
    fatal "could not find installed recoll extension. Looked in $ppath"
else
    echo "Recoll extension found in $recolldir"
fi

# Find about about the exact python
namepython=`which python3`
namepython=`realpath $namepython`
namepython=`basename $namepython`
echo Python is  $namepython

# Create the venv and install packages from pypi
mkdir -p $tdir || exit 1

python3 -m venv $tdir || exit 1
test -f $tdir/bin/activate || fatal $tdir/bin/activate not found after -m venv

. $tdir/bin/activate

for package in chardet fugashi unidic-lite jieba lxml mutagen \
               pygobject py7zr==0.22 python-mecab-ko pyhwp unrar jupyter 
do
    python3 -m pip install $package || exit 1
done

# Copy the recoll packages from the system lib: recoll, recollchm
for package in recoll recollchm;do
    cp -rp $recolldir/$package $tdir/lib/$namepython/site-packages || exit 1
done
