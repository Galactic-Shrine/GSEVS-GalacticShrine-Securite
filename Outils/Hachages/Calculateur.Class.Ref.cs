/**
 * Copyright © 2017-2026, Galactic-Shrine - All Rights Reserved.
 * Copyright © 2017-2026, Galactic-Shrine - Tous droits réservés.
 * 
 * Mozilla Public License 2.0 / Licence Publique Mozilla 2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
 * If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Modifications to this file must be shared under the same Mozilla Public License, v. 2.0.
 *
 * Cette Forme de Code Source est soumise aux termes de la Licence Publique Mozilla, version 2.0.
 * Si une copie de la MPL ne vous a pas été distribuée avec ce fichier, vous pouvez en obtenir une à l'adresse suivante : https://mozilla.org/MPL/2.0/.
 * Les modifications apportées à ce fichier doivent être partagées sous la même Licence Publique Mozilla, v. 2.0.
 **/

using System;
using System.Security.Cryptography;
using GalacticShrine.Enumeration.Securite;
using GalacticShrine.Exceptions;
using GalacticShrine.Securite.Properties;

namespace GalacticShrine.Outils.Hachages {

	/**
   * <summary>
   *   [FR] Calculateur de hachage générique.  
   *   [EN] Generic hash calculator.
   * </summary>
   **/
	public static class Calculateur {

		/**
     * <summary>
     *   [FR] Calcule le hachage de <paramref name="Donnees"/> selon <paramref name="Algorithme"/>.  
     *   [EN] Computes hash of <paramref name="Donnees"/> using <paramref name="Algorithme"/>.
     * </summary>
     * <param name="Donnees">
     *   [FR] Données à hacher.
     *   [EN] Data to hash.
     * </param>
     * <param name="Algorithme">
     *	 [FR] Algorithme de hachage à utiliser.
     *	 [EN] Hash algorithm to use.
     * </param>
     **/
		public static byte[] Calculer(ReadOnlySpan<byte> Donnees, Hachage Algorithme) {
			
      return Algorithme switch {

				Hachage.MD5 => MD5.HashData(source: Donnees),
				Hachage.SHA1 => SHA1.HashData(source: Donnees),
				Hachage.SHA256 => SHA256.HashData(source: Donnees),
				Hachage.SHA384 => SHA384.HashData(source: Donnees),
				Hachage.SHA512 => SHA512.HashData(source: Donnees),
				_ => throw new ArgumentOutOfRangeException(paramName: nameof(Algorithme), message: Resources.HachageNonPrisEnCharge)
			};
		}

		/**
     * <summary>
     *   [FR] Déduit l’algorithme de hachage utilisé à partir de la taille du hash en octets.  
     *   [EN] Infers hash algorithm from hash byte length.
     * </summary>
     * <param name="LongueurHachage">
     * 	 [FR] Taille du hachage en octets.
     * 	 [EN] Hash length in bytes.
     * </param>
     **/
		public static Hachage DevinerParTaille(int LongueurHachage) => LongueurHachage switch {

			16 => Hachage.MD5,
			20 => Hachage.SHA1,
			32 => Hachage.SHA256,
			48 => Hachage.SHA384,
			64 => Hachage.SHA512,
			_ => throw new GsArgumentException(Message: "Taille de hachage inconnue pour la déduction d’algorithme.", Parametre: nameof(LongueurHachage))
		};
	}
}
