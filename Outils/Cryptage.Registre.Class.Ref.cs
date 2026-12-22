/**
 * Copyright © 2023-2026, Galactic-Shrine - All Rights Reserved.
 * Copyright © 2023-2026, Galactic-Shrine - Tous droits réservés.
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
using System.Collections.Generic;
using System.Linq;
using GalacticShrine.Enumeration.Securite;
using GalacticShrine.Interface.Securite;
using GalacticShrine.Outils.Cryptages;

namespace GalacticShrine.Outils {
	/**
	 * <summary>
	 *   [FR] Registre interne des fournisseurs de chiffrement.  
	 *   [EN] Internal registry of encryption providers.
	 * </summary>
	 */
	public static class CryptageRegistre {
		/**
		 * <summary>
		 *   [FR] Dictionnaire des fournisseurs par type de cryptage puis par mode.
		 *   [EN] Dictionary of providers by encryption type and mode.
		 * </summary>
		 */
		private static readonly Dictionary<CryptageType, Dictionary<CryptageMode, CryptageInterface>> _ParTypeEtMode = new() {
			{
				CryptageType.Aucun,
				new Dictionary<CryptageMode, CryptageInterface>
				{
					{ CryptageMode.Aucun, new AucunCryptoProvider() } // Pas de cryptage - retour brut des données | no encryption - raw data return
				}
			},
			{
				CryptageType.CleApi,
				new Dictionary<CryptageMode, CryptageInterface>
				{
					{ CryptageMode.AesGcm, new CleApiAesGcmProvider()	},
					{ CryptageMode.AesCbc, new CleApiAesCbcProvider() },
					{ CryptageMode.AesCfb, new CleApiAesCfbProvider() },
					{ CryptageMode.AesCcm, new CleApiAesCcmProvider() }
				}
			},
			{
				CryptageType.MotDePasse,
				new Dictionary<CryptageMode, CryptageInterface>
				{
					{ CryptageMode.AesGcm, new MotDePasseAesGcmProvider() },
					{ CryptageMode.AesCbc, new MotDePasseAesCbcProvider() },
					{ CryptageMode.AesCfb, new MotDePasseAesCfbProvider() },
					{ CryptageMode.AesCcm, new MotDePasseAesCcmProvider() }
				}
			},
			{
				CryptageType.Combine,
				new Dictionary<CryptageMode, CryptageInterface>
				{
					{ CryptageMode.AesGcm, new CombineAesGcmProvider() },
					{ CryptageMode.AesCbc, new CombineAesCbcProvider() },
					{ CryptageMode.AesCfb, new CombineAesCfbProvider() },
					{ CryptageMode.AesCcm, new CombineAesCcmProvider() }
				}
			}
		};

		/**
		 * <summary>
		 *   [FR] Obtient le fournisseur de cryptage pour le type et le mode spécifiés.
		 *   [EN] Gets the encryption provider for the specified type and mode.
		 * </summary>
		 * <param name="Type">
		 *	 [FR] Type de cryptage souhaité.
		 *	 [EN] Desired encryption type.
		 * </param>	
		 * <param name="Mode">
		 *	 [FR] Mode de cryptage souhaité.
		 *	 [EN] Desired encryption mode.
		 * </param>
		 */
		public static CryptageInterface Obtenir(CryptageType Type, CryptageMode Mode) {
			if(_ParTypeEtMode.TryGetValue(Type, out var ParMode)) {
				// 1) Si le couple type/mode existe, on le renvoie
				if(ParMode.TryGetValue(Mode, out var Provider))
					return Provider;

				// 2) Sinon, on prend le premier mode disponible pour ce type
				if(ParMode.Count > 0)
					return ParMode.Values.First();
			}

			// 3) Fallback global : "Aucun" cryptage
			return _ParTypeEtMode[CryptageType.Aucun].Values.First();
		}
	}
}
